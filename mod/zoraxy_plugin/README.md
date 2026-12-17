# Zoraxy Plugin

## Overview
This module serves as a template for building your own plugins for the Zoraxy Reverse Proxy. By copying this module to your plugin mod folder, you can create a new plugin with the necessary structure and components.

## Instructions

1. **Copy the Module:**
    - Copy the entire `zoraxy_plugin` module to your plugin mod folder.

2. **Include the Structure:**
    - Ensure that you maintain the directory structure and file organization as provided in this module.

3. **Modify as Needed:**
    - Customize the copied module to implement the desired functionality for your plugin.

## Directory Structure
 zoraxy_plugin: Handle -introspect and -configuration process required for plugin loading and startup
 embed_webserver: Handle embeded web server routing and injecting csrf token to your plugin served UI pages

## Local changes

This copy is based on `github.com/tobychui/zoraxy/src/mod/plugins/zoraxy_plugin` and keeps two
local hardening fixes that upstream does not have (CSRF token escaping in `embed_webserver.go` /
`dev_webserver.go` and the path traversal checks in `dev_webserver.go`). On top of that it backports,
from Zoraxy 3.3.5 / 3.3.6, the pieces the bouncer needs:

- `DynamicSniffForwardRequest.ClientIP`: the client address resolved by Zoraxy's trusted-proxy rules (3.3.5+).
- `SniffResultDeny`, `ControlStatusCode_DENY` and `DynamicSniffForwardRequest.Deny()` to reject a request from the sniff step (3.3.6+).
- `EncodeForwardRequestPayload` takes the client IP, like upstream.

When updating from upstream, keep these changes (`git diff` against the Zoraxy copy shows them).
