package main

import (
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
)

// The Zoraxy plugin store (App Store -> Settings -> Add Source) reads a JSON array of
// {IconPath, PluginIntroSpect, DownloadURLs}. index.json is that file, .introspect feeds the
// official indexer, and both must always describe the version compiled into the binary.
//
// After changing pluginSpec (e.g. a version bump) run:
//
//	go test -run TestStoreFiles -update-store .
var updateStore = flag.Bool("update-store", false, "rewrite .introspect, index.json and .releaseurl from pluginSpec")

const (
	releaseBase = "https://github.com/" + info.PLUGIN_REPO + "/releases/latest/download"
	iconURL     = "https://raw.githubusercontent.com/" + info.PLUGIN_REPO + "/refs/heads/main/icon.png"
	// binaryName is the release asset prefix (see .github/workflows/CD.yml). Zoraxy requires the
	// installed binary to be named like its plugin folder, which is this name.
	binaryName = "zoraxycrowdsecbouncer"
)

var storePlatforms = []string{"linux_386", "linux_amd64", "linux_arm", "linux_arm64", "linux_mipsle", "linux_riscv64", "windows_amd64"}

type storeEntry struct {
	IconPath         string            `json:"IconPath"`
	PluginIntroSpect any               `json:"PluginIntroSpect"`
	DownloadURLs     map[string]string `json:"DownloadURLs"`
}

func expectedStoreFiles(t *testing.T) (introspect, index []byte) {
	t.Helper()
	urls := map[string]string{}
	for _, p := range storePlatforms {
		name := binaryName + "_" + p
		if strings.HasPrefix(p, "windows_") {
			name += ".exe"
		}
		urls[p] = releaseBase + "/" + name
	}
	var err error
	if introspect, err = json.MarshalIndent(pluginSpec, "", " "); err != nil {
		t.Fatal(err)
	}
	entry := []storeEntry{{IconPath: iconURL, PluginIntroSpect: pluginSpec, DownloadURLs: urls}}
	if index, err = json.MarshalIndent(entry, "", " "); err != nil {
		t.Fatal(err)
	}
	return append(introspect, '\n'), append(index, '\n')
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return reflect.DeepEqual(x, y)
}

func TestStoreFiles(t *testing.T) {
	wantIntro, wantIndex := expectedStoreFiles(t)
	if *updateStore {
		for path, data := range map[string][]byte{".introspect": wantIntro, "index.json": wantIndex} {
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(".releaseurl", []byte(releaseBase), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string][]byte{".introspect": wantIntro, "index.json": wantIndex} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !sameJSON(t, got, want) {
			t.Errorf("%s is out of date with pluginSpec: run `go test -run TestStoreFiles -update-store .`", path)
		}
	}
	rel, err := os.ReadFile(".releaseurl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rel)) != releaseBase {
		t.Errorf(".releaseurl = %q, want %q", rel, releaseBase)
	}
	// The plugin ID is kept from upstream so tags and plugin groups assigned in Zoraxy keep
	// working after switching to this fork.
	if pluginSpec.ID != "com.anthonyrubick.zoraxycrowdsecbouncer" {
		t.Errorf("plugin ID changed to %q: existing installs would break", pluginSpec.ID)
	}
}

// Every asset named in index.json must be produced by the release workflow, and a release must
// only be published from a tag that matches the version compiled in.
func TestStoreAssetsMatchReleaseWorkflow(t *testing.T) {
	raw, err := os.ReadFile(".github/workflows/CD.yml")
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, p := range storePlatforms {
		name := binaryName + "_" + p
		if strings.HasPrefix(p, "windows_") {
			name += ".exe"
		}
		if !strings.Contains(wf, "asset: "+name) {
			t.Errorf("release workflow does not build %s", name)
		}
	}
	if strings.Contains(wf, "prerelease: true") {
		t.Error("releases must not be pre-releases: releases/latest/download ignores them")
	}
}

func TestVersionConstantsAgree(t *testing.T) {
	want := "v" + itoa(info.VERSION_MAJOR) + "." + itoa(info.VERSION_MINOR) + "." + itoa(info.VERSION_PATCH)
	if info.VERSION_STRING != want {
		t.Errorf("VERSION_STRING = %q, want %q", info.VERSION_STRING, want)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
