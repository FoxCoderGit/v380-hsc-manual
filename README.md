<p align="center"><img src="assets/banner.svg" alt="v380-hsc-manual banner" width="100%"></p>

<p align="center">🌐 <a href="README.md">English</a> · <a href="README.ru.md">Русский</a></p>

<h1 align="center">V380 HSC — Practical Protocol Manual</h1>

<p align="center"><strong>Unofficial V380 Pro IP-camera HSC protocol manual (in Russian) + Python reference client: X25519/AES, relay/IOTC, media, PTZ, SD recordings.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/device-IP%20camera%20(V380%20Pro%20HSC)-555555?style=flat-square&labelColor=1a1b27" alt="Device: IP camera (V380 Pro HSC)">
  <img src="https://img.shields.io/badge/language-Python-3776AB?style=flat-square&labelColor=1a1b27" alt="Language: Python">
  <img src="https://img.shields.io/badge/docs-Russian-blue?style=flat-square&labelColor=1a1b27" alt="Documentation: Russian">
  <a href="https://github.com/FoxCoderGit/v380-hsc-manual/stargazers"><img src="https://img.shields.io/github/stars/FoxCoderGit/v380-hsc-manual?style=flat-square&labelColor=1a1b27&color=e3b341" alt="GitHub stars"></a>
  <img src="https://img.shields.io/badge/license-CC%20BY%204.0%20(text)-blue?style=flat-square&labelColor=1a1b27" alt="License: CC BY 4.0 (text)">
  <img src="https://img.shields.io/badge/status-unofficial-orange?style=flat-square&labelColor=1a1b27" alt="Status: unofficial">
</p>

<p align="center">
  <a href="#-quick-start"><strong>Quick start</strong></a> ·
  <a href="#-what-to-read">What to read</a> ·
  <a href="#-compatibility-and-access">Compatibility</a> ·
  <a href="SOURCES.md">Sources</a> ·
  <a href="https://github.com/FoxCoderGit/v380-hsc-manual/issues">Issues</a>
</p>

How to connect to your own V380 Pro HSC camera from your own client: account sign-in, key retrieval, X25519/AES, cloud relay, binary IOTC packets, video and audio, pan/light control, and reading SD recordings.

> 📖 **Documentation language:** the manual itself is written in **Russian** (the `docs/` chapters below). This README is an English overview of what the repository contains.
>
> ⚠️ This is **not an official manufacturer SDK**. The material was reconstructed from a source snapshot of the V380 Pro **2.2.81** client; observations apply to the HSC family, not to all cameras sold under the V380 brand. State of the material: **3 December 2026**.

The repository includes the manual and a reference core in `client/`. The client performs a short capture of the original video through your account, and the CameraSD library reads recordings over a separate channel.

## ✨ Highlights

| Area | What is covered |
| --- | --- |
| 🔑 **Account & keys** | Account sign-in, device list, X25519 session (`sid` / `exp`) |
| 🌐 **Relay & IOTC** | Cloud relay dispatch, TCP handshake, headers, secure type, live stream and keepalive |
| 🎥 **Media** | Selective AES decryption, HEVC/H.264 video, PCM/IMA ADPCM audio, timestamps |
| 🕹️ **PTZ & properties** | DPID read/write, pan/tilt, STOP, light and night vision |
| 💾 **SD recordings** | Listing with pagination, times, frame window, session refresh |
| 🐍 **Reference client** | Python core in `client/` plus the CameraSD library for recordings |
| 🔍 **Diagnostics** | How to find the failing stage and verify the received media |

## 🚀 Quick start

From the repository root on Linux:

```bash
python3 -m pip install -r requirements-core.txt
python3 -m unittest discover -s tests
python3 -m client --device-id 123456789 --output sample.es --duration 15
```

Replace the ID with your own camera's ID. Sign-in is prompted in the terminal. The output file contains the original video without audio and without a container.

> The first milestone is a **decodable video frame**, not just a successful HTTP response. Audio, control and SD reading can be added after that.

## 📖 What to read

The manual chapters are in Russian:

| Chapter | What you will understand |
| --- | --- |
| [1. Compatibility and connection route](docs/01-overview.md) | Required data and the exchange sequence |
| [2. Cloud API, signatures and keys](docs/02-api-and-keys.md) | Account authorization, device list, X25519 session |
| [3. Relay and IOTC](docs/03-relay-and-iotc.md) | TCP handshake, headers, secure type, live and keepalive |
| [4. Video, audio and timestamps](docs/04-media.md) | Selective AES decryption, HEVC/H.264, PCM/IMA ADPCM |
| [5. PTZ and camera properties](docs/05-controls.md) | DPID read/write, pan, STOP, light and night vision |
| [6. Listing and reading SD recordings](docs/06-sd.md) | Pagination, times, frame window and session refresh |
| [7. Diagnostics](docs/07-troubleshooting.md) | How to find the failing stage and verify the received media |
| [8. Documentation validation](docs/08-validation.md) | What was verified in this release and what is not yet established |

## 🛣️ The short route

```mermaid
sequenceDiagram
    participant C as Your client
    participant A as V380 API
    participant R as Relay
    participant D as Camera
    C->>A: Account sign-in, device list, public key
    C->>A: X25519 exchange → sid / exp
    C->>A: Dispatch → current relays
    C->>R: call(type=2) → channel parameters
    C->>R: TCP forward, 1500 bytes
    R-->>C: 1101 / 1000
    C->>D: Via relay: encrypted LIVE_START
    D-->>C: Attributes, video and audio
    C->>D: Keepalive and required commands
```

## ✅ Compatibility and access

The source description lists a verified 4G HSC camera **HSC V3L4GXHR**: software `V2.0.2.6(HSC_V3L4GXHR_20250419)`, firmware `Hw_EV3L_NG1__4G_20250419`. In this release, connecting to a device was not re-performed.

- The client uses the manufacturer's cloud for sign-in, keys and relay. Working without the phone app running does not mean independence from that cloud.
- You need an account with access to the camera and its ID. A QR code or the ID alone do not replace authorization.
- The salts/constants given are parts of the observed protocol. The fictitious ID `123456789` and the strings `TOKEN`, `BASE64_*` are placeholders. There are no working tokens, keys, QR codes, personal server addresses or camera identifiers here.

## ⚠️ Status and limitations

- **Unofficial:** not a manufacturer SDK, and not affiliated with the V380 Pro vendor.
- Observations apply to the **HSC family**, not to every camera under the V380 brand.
- Reconstructed from a V380 Pro **2.2.81** client snapshot; state of the material **3 December 2026**.
- Device connection was **not re-verified** in this release.
- Depends on the manufacturer's cloud for sign-in, keys and relay.

## 📚 Specification by section

Detailed specification chapters (in Russian):

- [Architecture](docs/01-overview.md)
- [Cloud API](docs/02-cloud-api.md)
- [Authentication](docs/03-authentication.md)
- [Cryptography](docs/04-cryptography.md)
- [Transport](docs/05-transport.md)
- [Packet formats](docs/06-packet-format.md)
- [Video](docs/07-video.md)
- [Audio](docs/08-audio.md)
- [Command catalogue](docs/09-commands.md)
- [SD recordings](docs/10-sd-recordings.md)
- [Device settings](docs/11-device-settings.md)
- [Events](docs/12-events.md)
- [Reconnection](docs/13-reconnection.md)
- [Error codes](docs/14-error-codes.md)
- [Compatibility](docs/15-compatibility.md)
- [Validation results](docs/16-validation.md)
- [Unknown parts](docs/17-unknowns.md)

> Note: the “What to read” guide (chapters 1–8) and this specification list point at the same `docs/` tree from two angles; some filenames overlap in numbering (e.g. `docs/02-api-and-keys.md` vs `docs/02-cloud-api.md`) exactly as in the original README.

## ❓ FAQ

**Is this an official SDK?**
No. It is an unofficial, independently reconstructed manual with a Python reference client.

**Does it work without the manufacturer's cloud?**
No. The client uses the manufacturer's cloud for sign-in, keys and relay, even though the phone app does not need to be running.

**Does it work with any V380 camera?**
Observations apply to the HSC family (verified camera: HSC V3L4GXHR), not to all cameras under the V380 brand.

**What language is the manual in?**
Russian. This README is only an English overview.

## 📄 Source and use

The material was reworked from an archive provided by the author; specific sources, checksums and the limits of reliability are in [SOURCES.md](SOURCES.md). The manual text is distributed under **CC BY 4.0** with attribution to FoxCoderGit. This is not a license for the V380 Pro application, its libraries, or the manufacturer's services.

---

### More projects by FoxCoderGit

- [icsee-funsdk](https://github.com/FoxCoderGit/icsee-funsdk) — unofficial Python research library for iCSee (Xiongmai FunSDK) cameras.
- [v360-ppcs](https://github.com/FoxCoderGit/v360-ppcs) — experimental independent Python client for V360 Pro PPCS cameras.
- [apk-inspector](https://github.com/FoxCoderGit/apk-inspector) — inspect APK files locally in your browser, no upload.
- [AstraGram](https://github.com/FoxCoderGit/AstraGram) — unofficial Telegram client for Android with Python plugins.
