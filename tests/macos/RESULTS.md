# Apple Silicon provider validation

The alpha.4 CLI no longer ships the experimental system extension. The historical [alpha.3 performance report](../../docs/performance.zh-CN.md) records the earlier implementation.

| Check | Result |
|---|---|
| Official ProxyBridge 4.3.0 installer | SHA-256 matched the published installer. Gatekeeper reported a notarized Developer ID. Both the app and the system extension verified after extraction. Neither was installed. |
| Independent parser | The upstream Swift parser accepted generated profiles with 1, 2, 7 and 32 application selectors, covering 3, 6, 21 and 96 rules without warnings. |
| Provider test process | Normal shutdown, pending permission, partial rule acceptance, unexpected DNS state, provider crash, missing cleanup receipt, lost parent, stalled parent and 10-second expiry were exercised with an inert CLI double. |
| Import | Incoming listener, TUN, routing and capture settings were ignored. Invalid data preserved the earlier private profile. A live instance refused replacement. |
| Existing network | The guard compared four network client processes, listening ports, DNS, proxies, extensions and default routes. No system capture was activated. |

The upstream parser does not activate an extension. The test process does not intercept traffic. A live system approval and an end-to-end selected application test remain outstanding. See the [Mac test guard](../../docs/macos.md#test-guard). Windows has only a static compile check.
