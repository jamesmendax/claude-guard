# MCP Bridge for Claude Guard 2.1.36

[Guard 2.1.36](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.36) includes Bridge 2.7.5+local.13 in both Windows packages. This integration uses the [codex-mcp-bridge project](https://github.com/buidangminh23/codex-mcp-bridge) with Windows-specific changes for Guard. It is independent of the client vendors.

## Get connected

1. Check the download against `MCP-Bridge-SHA256SUMS.txt`. Install the matching pair or extract it into an empty folder. Keep the GUI and console together. Read the [upgrade notes](../README.md#choosing-a-package) before changing an existing installation.
2. Run the Guard GUI as an ordinary user and open **MCP Bridge** in the sidebar or tray. It is off on first use. Set the full paths to trusted x64 **node.exe** (Node.js 22.13 or newer, preferably Node 24) and **python.exe** (CPython 3.11 or newer). Use actual local executable files. A Store execution alias or a redirected directory will fail validation.
3. Choose your actual existing Codex data folder. It normally matches the folder selected by the host's `CODEX_HOME`. Optionally select a trusted native Claude Code `claude.exe` for the protected CLI route. Leave this field empty if you only use Claude Desktop. The Windows Desktop route expects the original Microsoft Store app and the signed-in user's profile. Neither client, runtime nor sign-in is supplied or installed by Guard.
4. List any existing project directories that Claude may not contact, one per line. The restrictions apply to these directories and descendants, including paths resolved to them. They do not block Codex from communicating with Antigravity. This is routing policy for the Bridge, not a file-system or network sandbox.
5. Choose **Verify and save**. Review the selected programs before trusting them. Saving records their file hashes and creates local registration snippets. Enable the switch, then merge only the entries you need into the relevant client settings. Do not replace unrelated servers. Reconnect the tools in each application. If the host keeps an old process, reconnect it when your work is idle.
6. Use the **App connections** counters to check each endpoint. Multiple conversations can have separate connections. A connection proves the transport is ready. Delivery still depends on the selected application, session, account, identity, project and its own inbound permissions.

## Upgrading an existing Bridge

Wait for transfers to finish. Turn off the previous Bridge and quit the previous Guard when no session is active. In the new Guard, verify the runtime paths, Codex data location and Claude exclusions, then save. The public release keeps a separate binding per version. Keep its generated fingerprints intact.

For Codex, replace the previous Guard entries `claude-bridge`, `codex-native-relay` and `antigravity-bridge` and their corresponding environment blocks with the generated `[mcp_servers.mcp-bridge]` fragment. Change only entries pointing to the previous Guard installation. Update the Claude, Antigravity and sidecar entries you use with their new fragments. Keep unrelated settings. Enable Bridge and reload the tools when idle. If you roll back, use the matching registrations for that release.

## Reconnection and memory

While enabled, a verified Codex or Antigravity host can reconnect to the returning dispatcher under the same binding. A changed executable, account, parent process or binding requires fresh verification. A closed client needs to be opened again by its user. Reconnection does not resend an uncertain task. Check the original request and receipt before sending again.

A small host serves the tool catalog and starts workers when needed. Eligible idle workers exit after 60 seconds. An application can keep its host connected without any transfer. Antigravity needs both its outbound connection and its receiver to show full readiness. A host that has already stopped may require the application to reconnect its tool after you turn the switch back on.

## Registration fragments

| Panel | Where to merge it | Function |
| --- | --- | --- |
| Codex | Codex `config.toml` | One entry for the native receiver and both senders |
| Claude | `mcpServers` for the protected Desktop or Code client | Codex and Antigravity senders |
| Antigravity | Antigravity `mcp_config.json` | Send to existing Codex and Claude sessions |
| Sidecar | The Antigravity `codex-bridge` sidecar entry, normally `.gemini/config/sidecars/codex-bridge/sidecar.json` | Receive on Antigravity Desktop |

For native Antigravity delivery, enable the sidecar and choose its project in Antigravity. The application owns that choice. Native session support depends on the host exposing the corresponding interfaces. Codex needs its native relay for replies. A disconnected or unverified destination can refuse a delivery. A queued message is not a receipt. Review the outcome before retrying an uncertain send.

The generated snippets contain local paths and a configuration fingerprint. Do not publish them. No chat text, authentication data, saved model provider or user's exclusions are embedded in this release. Existing client permissions remain authoritative. A running Bridge can pass sensitive messages to the chosen client and its configured services. Only share material you intend the recipient to receive.

## Shutdown and changes

Use the Bridge page or tray to stop accepting work. Existing transfers are allowed to finish. The dispatcher waits for the registered workers to close. Guard checks the final report and process state before showing **Off**. If it cannot confirm termination, it shows **Check**. Close or reconnect the corresponding MCP tool when it is idle. Do not force a protected client to exit for a Bridge update.

Bridge operates independently of the Guard protection clocks. Low memory can block enabling the dispatcher. Turning off Bridge leaves Guard running. A client may attempt to reconnect after the switch is turned off. The port exits without opening another dispatcher. Remove its entries in that client if the host keeps relaunching it.

Local runtime files, the preferences and binding are under the current user's local application data folder in `ClaudeGuardNative\Bridge\2.1.36`. Turn the switch off before changing paths or updating Node.js, Python or Claude Code. Verify and save again, update the generated registrations and reconnect. A different GUI or console, changed runtime files, indirect paths or a changed executable can block activation. Do not disable the checks to make an old registration work.

## Verification

The public source includes the [dispatcher](src/desktop_resident.py), [Windows helper sources](src/BridgePipeInfo.cs), [Guard controls](../native/ui/OrbitBridge.cs), the [runtime allowlist](runtime-files.txt) and the [SDK dependency inventory](vendor/SOURCE-MAP.json). The alternative CLI uses the ordinary Guard console's managed run. It is optional. The public client is responsible for its own login, permissions and session history.

Run from the source root after building Setup on Windows x64. Use Node.js 24 for the test harness. Choose a new, nonexistent test folder for the final command. Its parent must already exist. Replace the two example variables with paths you control.

```powershell
node --test --test-concurrency=1 "bridge/test/*.test.mjs"
& $python -I -B -S -X utf8 -m unittest discover -s bridge/test -p 'test_*.py'
node tests/BridgeSmoke.cjs native/.build $python $emptyTestFolder
```

The automated checks use synthetic session histories, test process identities and simulated application responses. The last command builds a short-lived test host from the same controller source and embedded runtime. It uses disposable empty profiles, the matching console, a local named pipe and MCP standard input and output. Its simulated host is not the shipping Guard GUI. It does not sign in to a client or verify a live user conversation. Only remove the designated test folder after the processes have finished.

## Notices

The Bridge uses MIT-licensed code by Bui Dang Minh, with modifications to the lifecycle, transport, installation, path handling, Guard checks and project controls. See the [MIT notice](LICENSE) and [dependency notices](vendor/THIRD-PARTY-NOTICES.txt). The readable bundle is included. The shipped SDK does not need a global npm installation, a post-install script or a browser-based remote desktop.
