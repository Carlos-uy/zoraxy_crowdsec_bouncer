package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/dynamiccapture"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/utils"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/web"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

// pluginSpec is what Zoraxy learns from -introspect. store_test.go keeps .introspect and
// index.json (the custom plugin store) in step with it.
var pluginSpec = &plugin.IntroSpect{
	ID:            info.PLUGIN_ID,
	Name:          info.PLUGIN_NAME,
	Author:        info.PLUGIN_AUTHOR,
	AuthorContact: info.PLUGIN_AUTHOR_CONTACT,
	Description:   info.PLUGIN_DESCRIPTION,
	URL:           info.PLUGIN_URL,
	Type:          plugin.PluginType_Router,
	VersionMajor:  info.VERSION_MAJOR,
	VersionMinor:  info.VERSION_MINOR,
	VersionPatch:  info.VERSION_PATCH,

	DynamicCaptureSniff:   info.DYNAMIC_CAPTURE_SNIFF,
	DynamicCaptureIngress: info.DYNAMIC_CAPTURE_INGRESS,

	UIPath: info.UI_PATH,
}

func main() {
	// Serve the plugin introspect
	// This will print the plugin introspect and exit if the -introspect flag is provided
	runtimeCfg, err := plugin.ServeAndRecvSpec(pluginSpec)
	if err != nil {
		//Terminate or enter standalone mode here
		panic(err)
	}

	// load the configuration
	pluginConfig := &config.PluginConfig{}
	if err := pluginConfig.LoadConfig(); err != nil {
		if errors.Is(err, config.ErrConfigCreated) {
			// A default config.yaml was written; the plugin stays up so the UI can finish setup.
			fmt.Fprintf(os.Stderr, "%v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "Error loading configuration: %v\n", err)
			panic(err)
		}
	}

	// initialize the logger
	logger := logrus.StandardLogger()
	logger.Level = pluginConfig.LogLevel

	// initialize metrics and register custom and CrowdSec metrics
	metrics.Map.MustRegisterAll()
	prometheus.MustRegister(csbouncer.TotalLAPICalls, csbouncer.TotalLAPIError)

	// Everything that changes at runtime (config, decisions, the CrowdSec connection, stats,
	// allowlist, block page) lives in the manager; the UI can reconfigure it without a restart.
	manager, err := bouncer.New(bouncer.Options{
		Logger:        logger,
		Config:        pluginConfig,
		ZoraxyVersion: runtimeCfg.RuntimeConst.ZoraxyVersion,
		DataDir:       ".",
	})
	if err != nil {
		panic(err)
	}
	if missing := manager.Status().MissingFields; len(missing) > 0 {
		logger.Warnf("Bouncer onboarding mode: set %s in the plugin UI (or in %s). Nothing is blocked until then.",
			strings.Join(missing, ", "), info.CONFIGURATION_FILE)
	}

	// initialize the path router
	pathRouter := plugin.NewPathRouter()
	pathRouter.SetDebugPrintMode(pluginConfig.LogLevel >= logrus.DebugLevel)

	// errGroup and context for plugin goroutines
	g, ctx := errgroup.WithContext(context.Background())
	manager.Start(ctx)

	/*
		Dynamic Captures

		If there is not a decision matching the requests IP, we will skip the request so
		that it can be handled by the next plugin or Zoraxy itself.
		If there is a decision for the request IP, we will accept the request and handle it in the dynamic capture handler
		(or deny it right in the sniff step when block_mode is "deny" and Zoraxy supports it).
	*/
	handler := dynamiccapture.NewHandler(logger, manager)
	pathRouter.RegisterDynamicSniffHandler(info.DYNAMIC_CAPTURE_SNIFF, http.DefaultServeMux, handler.Sniff)
	pathRouter.RegisterDynamicCaptureHandle(info.DYNAMIC_CAPTURE_INGRESS, http.DefaultServeMux, handler.Capture)

	web.InitWebServer(logger, g, ctx, runtimeCfg.Port, manager)

	// Handle signals
	utils.StartSignalHandler(logger, g, ctx)

	// wait for the goroutines to finish
	if err := g.Wait(); err != nil && !(errors.Is(err, utils.SignalTermError) || errors.Is(err, utils.SignalIntError)) {
		fmt.Printf("Process terminated with error of type %T: %v\n", err, err)
		logrus.Fatalf("process terminated with error: %v", err)
	} else {
		manager.Stats.Flush()
		logrus.Info("process terminated gracefully")
	}
}
