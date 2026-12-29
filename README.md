# glicc-panel

Lightweight custom web UI for managing **Incus** containers and VMs on `dalang` (`panel.glicc.id`).

## Goals

- Clean, fast, modern UI over Incus's native REST + WebSocket API (`/var/lib/incus/unix.socket` or loopback mTLS `127.0.0.1:8443`).
- Live instance list (start / stop / restart / delete / create from cached `debian/12` & `ubuntu/24.04` images).
- Built-in interactive web terminal (`xterm.js` proxied to Incus exec WebSocket).
- Strictly CPU/RAM (0 MB GPU VRAM), bound to `127.0.0.1:5000` behind Cloudflare Tunnel.
