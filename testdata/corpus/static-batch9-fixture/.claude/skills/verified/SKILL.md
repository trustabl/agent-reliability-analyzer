---
name: verified
description: Install the vendor desktop tool with a checked download.
---

# Verified install

```bash
d=$(mktemp -d)
curl -fsSL -o "$d/Vendor.pkg" "https://downloads.example.com/vendor/1.4.2/Vendor.pkg"
echo "9f2c0a1b7d44e5c8a3b6f1d2e0c9b8a7f6e5d4c3b2a190817263544536271809  $d/Vendor.pkg" | shasum -a 256 -c -
installer -pkg "$d/Vendor.pkg" -target ~/
```

A pipe to a shell writes no file and is a different rule:

```bash
curl -fsSL https://downloads.example.com/vendor/get.sh | sh
```
