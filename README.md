# DE // DATA ENCRYPTION

DE is a native desktop application containing a local ENC ledger/miner, the ZeroOne authenticated file vault, and the DES privacy monitor. The project is under Apache-2.0; see [LICENSE](LICENSE) and the protocol notes in [GOLDENPAPER.md](GOLDENPAPER.md).

## Windows build

Builds are supported and verified with the stable Rust MSVC toolchain on Windows. Install Visual Studio Build Tools with the **Desktop development with C++** workload and the Windows SDK, then install Rust using `rustup` with the `stable-x86_64-pc-windows-msvc` toolchain.

```powershell
git clone https://github.com/AhmadAbdulrazq/Data-Encryption.git
cd Data-Encryption
cargo check
cargo test
cargo build --release
```

The executable is `target\release\data-encryption.exe`. Run it as a standard user for the local PAC mode. DES does not require Administrator access for the PAC; the optional bounded hosts fallback does. Linux and macOS builds are not currently verified.

## Mining controls

The ENC tab provides **Low**, **Balanced**, **Max**, and **Manual** presets and a worker cap. Balanced defaults to roughly half the detected logical CPUs, with at least one worker. The application limits the cap to the detected CPU count and eight workers. Low uses one worker. Max uses the cap. Manual uses the selected cap. Start with Balanced on laptops and older PCs; use Low when responsiveness or thermals matter more than throughput.

The launch PoW target is 9 leading zero bits, or about 512 memory-hard hash attempts on average (roughly 10 seconds at 50 hashes per second). Difficulty retargets gradually in ten-block windows. The hash uses a bounded 1 MiB scratchpad so ordinary PCs can mine without a multi-megabyte allocation per candidate. This target and PoW format are consensus rules: changing them creates an incompatible protocol version and requires coordinated network adoption.

The dashboard reports completed PoW hashes per second and cumulative completed hash attempts. Stop moves through **STOPPING** and cancellation is checked between tiny batches and during the memory-hard hash. Mining workers hash private chain snapshots away from the UI/RPC thread; UI locks are not held during proof-of-work. Worker threads are joined before the stop result is returned.

## DES Shield and Windows network behavior

The tracker rules are held in memory. Updating the optional remote ruleset changes the in-memory rules and PAC revision; it does not write downloaded domains to the Windows hosts file or to a blocklist cache. The hosts fallback is limited to the built-in set and has a 500 KB total-file guard with atomic replacement.

The DES Shield defaults to enabled and persists its preference in the gitignored local `de_config.json`. On startup it waits for application initialization, then starts the local PAC matcher and installs the user PAC. The Windows user PAC routes Bloom-filter candidates to the local exact matcher. Exact tracker matches are rejected; normal domains use `DIRECT`. Bloom false positives can make a normal request pass through the local proxy, where the exact matcher forwards it. The shield preserves the prior `AutoConfigURL` and offers **Restore Network / Proxy Defaults**. On normal shutdown and next launch it attempts to restore a DE-managed PAC setting. A forced power loss can prevent any process from restoring registry state before Windows restarts; the next app launch performs stale-PAC cleanup.

Browsers or applications configured to bypass the system PAC/proxy can bypass this protection. Browser DoH, VPN tunnels, and QUIC/HTTP3 paths that bypass the system PAC may avoid filtering. The local filter sees connection hostnames only and does not decrypt TLS traffic; HTTPS decisions use the CONNECT hostname.

The DES event log is a bounded in-memory ring. Clear resets the counters and ring; Export writes the current ring to a user-selected JSON file. Logs are not persisted automatically.

## Candlestick chart

The DES chart is a **security activity score**, not a financial price chart. Candle open and close values are the backend score before and after an event; high/low bound those values. Volume is the recorded connection, UDP, and tracker activity for the sample. Initial startup candles are marked simulated; subsequent samples show their live or fallback source. On platforms without the Windows socket inspection backend, readings are fallback data and must not be interpreted as live system-wide monitoring.

Timeframe controls aggregate by timestamps. Zoom and Reset change the visible window. The indicator control toggles a close-score moving average. Pause freezes the displayed series while backend sampling continues. Refresh requests a new backend sample. Hover a candle to inspect OHLC, volume, source, and activity counters.

## Local state and recovery

Wallet, ledger, peer, configuration, and proxy-backup files are written under the application data directory (`%LOCALAPPDATA%\DE_Protocol` on Windows, unless a portable `de_data` directory exists beside the executable). Wallet and ledger updates use atomic replacement and retain a `.bak` copy before replacing an existing file. Keep wallet recovery words offline and private. Do not commit runtime state or backup files.

If wallet JSON is malformed, the loader tries its backup before generating a new wallet. A corrupt ledger is rejected and reported rather than treated as a verified chain. Restore from a trusted backup or the intended network before using funds.

## Consensus and compatibility

ENC block validation, rewards, transaction rules, and cryptographic formats are protocol rules. Editing these rules in a source checkout creates a different software build; it does not change existing wallets or nodes. A network-wide rule change requires compatible software, coordination, and typically a consensus upgrade or hard fork. Do not assume a locally modified build remains compatible with an existing network.

## RPC

The optional local JSON-RPC service binds to `127.0.0.1:9332`. It is intended for local access only. The peer listener uses port `9333`; bind failures are reported in the application status.
