package info

const (
	PLUGIN_ID             = "com.anthonyrubick.zoraxycrowdsecbouncer"
	PLUGIN_NAME           = "Crowdsec Bouncer Plugin for Zoraxy"
	PLUGIN_AUTHOR         = "Anthony Rubick (fork: Carlos-uy)"
	PLUGIN_AUTHOR_CONTACT = "https://github.com/AnthonyMichaelTDM"
	PLUGIN_DESCRIPTION    = "This plugin is a Crowdsec bouncer for Zoraxy. It blocks requests based on Crowdsec decisions, with trusted client-IP resolution, an allowlist (IPs, CIDRs and DDNS names), persistent statistics and a customizable block page."
	PLUGIN_URL            = "https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer"
	// PLUGIN_REPO is where releases are published (used by the update check).
	PLUGIN_REPO             = "Carlos-uy/zoraxy_crowdsec_bouncer"
	UI_PATH                 = "/"
	WEB_ROOT                = "/www"
	API_PATH                = "/api"
	DYNAMIC_CAPTURE_INGRESS = "/d_capture"
	DYNAMIC_CAPTURE_SNIFF   = "/d_sniff"
	CONFIGURATION_FILE      = "./config.yaml"
	BOUNCER_TYPE            = "zoraxy-crowdsec-bouncer"

	VERSION_MAJOR  = 1
	VERSION_MINOR  = 3
	VERSION_PATCH  = 1
	VERSION_STRING = "v1.3.1"

	// BOUNCER_USER_AGENT must use the name/version format expected by CrowdSec's LAPI.
	BOUNCER_USER_AGENT = BOUNCER_TYPE + "/" + VERSION_STRING
)
