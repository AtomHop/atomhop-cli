# Windows source integration

The Windows adapter targets the [official ProxyBridge CLI](https://proxybridge.interceptsuite.com/docs/windows-cli/) and the [4.4.0 default installation](https://github.com/InterceptSuite/ProxyBridge/tree/v4.4.0_Windows/Windows). It is pending Windows runtime validation. This preview does not publish a Windows executable.

An explicit AtomHop configuration needs no provider. For selected applications, use a separate elevated console on a test machine with ProxyBridge installed in the default 64-bit Program Files directory. Close the provider GUI. Use a new, private state directory created by AtomHop.

```yaml
mixed-port: 17897
atomhop:
  capture:
    mode: transparent
    trial-seconds: 30
    include:
      - { platform: windows, process: example-agent.exe }
```

`atomhop bridge-profile -c config.yaml` emits the [Windows format](https://proxybridge.interceptsuite.com/docs/windows-profiles/). Exact executable names can match multiple instances. The CLI sends a private, temporary profile containing a numeric SOCKS5 proxy ID, a string port and named rules to `ProxyBridge_CLI.exe --profile FILE --verbose 1`. The provider's traffic log is disabled. Activity output is used for session receipts and discarded. The provider runs in its own process group and job. Normal shutdown requests a console break. Exiting the supervisor closes the job. No global service is stopped.

The control plane uses local named pipes with a user-specific ACL and server SID checks. The per-user state directory must have the dedicated ACL created by AtomHop. Avoid sharing credentials between elevated and unprivileged instances. Verify the actual provider version, privileges, driver setup, pipe isolation, console output and cleanup on Windows before deployment.
