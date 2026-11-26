# Reveal hidden strings (swift-confidential) with Frida

For a build you can't rebuild from source. You run it on a **separate jailbroken iOS device**; your Mac
drives it over USB. The app decodes its own obfuscated literals at runtime — this prints them as it does.

> Use this only on an app you are authorised to test.

## What you need

- A **jailbroken iOS device** (checkra1n / palera1n / Dopamine — must match the device + iOS).
- **Frida server on the device** (from the Frida Cydia/Sileo repo, or push the matching `frida-server`
  binary and run it as root). It must be the same major version as the host `frida` below.
- **Host tools on the Mac**: `pip3 install frida-tools` (or `brew install frida` — not `frida-tools`).
- The device connected over USB (`-U`). Wi-Fi works too with `frida -H <device-ip>`.

## Steps

```bash
# 1. Confirm the device is reachable and Frida server is running:
frida-ps -U | head        # should list running processes

# 2. Find the app's bundle id (or copy it from the App Review Lab report):
frida-ps -Uai | grep -i <appname>

# 3. Launch the app under the script (spawns it, hooks before main):
frida -U -f <bundle.id> -l reveal-secrets.js --no-pause

#    …or attach to it already running:
frida -U -n <AppName> -l reveal-secrets.js
```

Then **walk through every screen** — each secret is only decoded when the app first reads it, so a value
appears the moment its screen loads. Lines look like:

```
[secret json] "https://pay.example.com/checkout"
[secret json] ["phonepe","gpay","paytm"]
```

## If nothing prints

1. Check Frida is actually attached: `frida-ps -U | grep -i <app>`.
2. Raise `SIZE_MAX` at the top of `reveal-secrets.js` (long secrets, e.g. certs).
3. Your Foundation build may decode through a different symbol. Dump candidates and add the symbol to
   Strategy 1's regex:
   ```bash
   frida -U -n <App> -e 'Process.enumerateModules().forEach(m=>{try{Module.enumerateSymbols(m.name).forEach(s=>{if(/[Dd]ecode|JSON/.test(s.name))console.log(m.name,s.name)})}catch(e){}})'
   ```
4. **Most exact route:** [frida-swift-bridge](https://github.com/frida/frida-swift-bridge) can enumerate
   Swift types and call the generated `$`-projection accessors directly, which runs the app's own decoder
   with no guessing. Heavier setup, version-sensitive, but it reads every secret.

## Why not decode it from the file instead?

The nonce, the step order and the key all live *inside the app* (nonce as `MOVZ`/`MOVK` instructions, the
pipeline as compiled code, names stripped). There is no record in the file to decode against, so running
the app's own decoder — here, or with `lldb po YourLiterals.$secret` if you have the source — is both the
reliable and the simplest route. Static file-only recovery is not dependable (App Review Lab tries it and
usually recovers nothing).

## Note

This is best-effort and not tested against every iOS / Foundation version — treat the hooks as a starting
point and tune per the steps above. It never prints a wrong value (each candidate must parse as the JSON
the library actually produces), but it may print fewer than all of them.
