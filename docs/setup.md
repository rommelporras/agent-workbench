# Agent Workbench (`agw`) — Setup & Runtime Guide

## 1. Supported Foreground Baseline (WSL2, `v0.3`)

Agent Workbench's supported baseline is running `agw serve` in a foreground WSL2 Ubuntu terminal and opening it in your Windows 11 browser:

```bash
# Build the compiled embedded binary
make build

# Verify runtime dependencies and state directory health (read-only)
./bin/agw doctor

# Run in foreground on 127.0.0.1:47821
./bin/agw serve
```

Open **`http://localhost:47821`** in Windows 11 Chrome.
- On port conflict, override explicitly: `./bin/agw serve --port 47822`.
- Verify health from WSL2: `curl -sS -H 'Host: localhost:47821' http://127.0.0.1:47821/healthz`.

For repository registration, opt-in views, handoffs, and config restore, follow the [user guide](user-guide.md).

---

## 2. Opt-In Always-On Boot Profile (WSL2 + Windows 11)

> **Qualification Notice:** Always-on persistence on a company-managed laptop is **opt-in** and depends on your host Windows/WSL2 version, `systemd` user lingering, WSL idle timers, power/battery policy, and corporate IT rules. If persistence is unsuitable or blocked by policy, keep using the foreground baseline above.

### Prerequisites
- WSL2 with `systemd=true` enabled in `/etc/wsl.conf`.
- Install the compiled binary to `~/.local/bin/agw`:
  ```bash
  mkdir -p ~/.local/bin
  cp bin/agw ~/.local/bin/agw
  ```

### Step A: Enable User Service & Lingering in WSL2
```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/agw.service.example ~/.config/systemd/user/agw.service
systemctl --user daemon-reload
systemctl --user enable --now agw.service

# Required so the user manager persists when no interactive WSL terminal is open:
loginctl enable-linger "$USER"
```

### Step B: Optional Windows 11 Logon Wake & Idle Keepalive
WSL2 shuts down automatically after all foreground processes exit unless configured otherwise (affecting all distros in your user profile):
1. **Task Scheduler (non-admin user task):** Create a task triggered *"At log on"* (hidden) running:
   ```text
   wsl.exe -d <YourDistroName> --exec /bin/true
   ```
2. **WSL idle timers (`%USERPROFILE%\.wslconfig`):** Configure `vmIdleTimeout=-1` (and check your WSL version's distro idle settings per Microsoft WSL documentation).

### Step C: Qualification Checklist (Verify Before Relying on Boot Persistence)
1. **Cold logon:** Reboot Windows, log on without opening a WSL terminal, and open `http://localhost:47821` in Chrome.
2. **Idle survival:** Close all WSL terminals, wait past both distro and VM idle intervals, and re-test Chrome.
3. **Sleep / Hibernate / VPN:** Verify `http://localhost:47821` responds after sleep, hibernate, and corporate VPN/proxy changes.
4. **Port collision check:** Confirm no Windows-native process is bound to `47821` (`netstat -ano | findstr 47821`) and `agw.service` is the owner in WSL (`systemctl --user status agw.service`).
5. **Battery & RAM check:** Measure VM memory/battery impact on battery-only logon; adjust Task Scheduler power conditions if needed.

### Clean Rollback / Removal
```bash
# In WSL2:
systemctl --user disable --now agw.service
rm -f ~/.config/systemd/user/agw.service
systemctl --user daemon-reload
# Optionally disable lingering: loginctl disable-linger "$USER"
```
On Windows, delete the user Task Scheduler entry and revert `vmIdleTimeout` in `%USERPROFILE%\.wslconfig`.

---

## 3. Frontend Visual, Responsive & Accessibility Verification

Every UI milestone should pass a live browser check against the compiled embedded binary before release:
1. **Desktop (`1440x900`) & Split-Screen (`768x900`):** Verify centered wide-screen layout, balanced card heights, and **zero horizontal overflow** (`scrollWidth <= clientWidth`) with all form controls visible at `768px`.
2. **Keyboard & Accessibility:** Verify high-contrast `:focus-visible` rings on inputs and buttons, semantic landmarks (`<nav aria-label>`, `<main>`, `<header>`), `aria-current="page"`, sequential heading levels (`h1` → `h2`), and WCAG AA contrast on muted/disabled labels.
3. **Runtime & CSP Hygiene:** Verify zero console errors, zero CSP violations, and zero external network requests.
4. **Automated Security Suite:** Run `make test-browser` (Playwright against the compiled embedded SPA).
