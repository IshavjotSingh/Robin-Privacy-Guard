# Step 29 controlled Robin and Tor connectivity

The project-owned runtime targets `socks5h://127.0.0.1:9150`. It uses Robin's `scrape.get_over_tor` for the HTTP request. It starts with the live destination unset. Both the launcher and worker require a verified publisher listing and recorded approval of the exact destination before a live request.

## Local verification

Run from the project root:

```powershell
& .\benchmark\live_robin\Invoke-ControlledTor.ps1 -Mode Verify
```

The launcher checks that `tor.exe` owns the loopback listener and verifies the pinned Robin checkout, privacy guard, and adapter. It enables temporary Windows Firewall outbound blocks for both Python executable paths, validates the active rules, and removes them when the worker exits. It starts an isolated worker with an empty inherited environment, apart from the settings it explicitly supplies. The worker's network policy permits only IPv4 TCP to `127.0.0.1:9150`. It denies DNS lookups and returns the literal proxy address to PySocks without using the system resolver. PySocks performs destination resolution through Tor. The policy also denies child process launches and Python file writes.

The offline tests cover the exact endpoint, environment override rejection, IPv4 and IPv6, UDP and local DNS rejection, a proxy failure with no direct fallback, redirects, approval checks, and response-body handling. The live Tor process is used only for a local SOCKS5 greeting in verification mode. This establishes the listener's response under the active policy. It does not exercise Tor's remote routing.

## Proposed public onion endpoints

The proposed publisher is the Tor Project. Its official directory to verify is [Tor Project Onion Services](https://onion.torproject.org/). The v3 host passes the address checksum check. Publisher ownership and endpoint paths are pending verification against an official copy, because this step made no external requests.

| Candidate | Exact URL for review |
| --- | --- |
| Tor Project homepage, proposed for the single connectivity request | `http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/` |
| Tor Project About page | `http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/about/` |
| Tor Browser download information page | `http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/download/` |

Only the homepage is a candidate for the connectivity worker. After publisher verification and approval of that exact URL, record both in [runtime.json](runtime.json). The approved check will issue one streamed GET with a 15-second connect timeout, a 15-second read timeout, and a 60-second worker limit. It follows zero redirects and makes no retries. It records outcome, HTTP status when available, and elapsed time through the response headers. The worker closes the response without consuming its body. It has no search, model, pivot, or investigation-storage entry points.

## Approval boundary

A supplied copy of the official publisher listing can close the provenance check offline. An external publisher-listing lookup requires approval. Approval of the exact onion destination is separate. Settings in Tor Browser and Proton VPN are outside this launcher.
