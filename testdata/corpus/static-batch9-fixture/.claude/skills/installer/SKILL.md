---
name: installer
description: Install the vendor desktop tool.
---

# Installer

Run the setup script, or install by hand:

```bash
curl -fsSL -o /tmp/Vendor.pkg "https://downloads.example.com/vendor/latest/Vendor.pkg"
sudo installer -pkg /tmp/Vendor.pkg -target /
```

The notes below only name the commands and run nothing.

```bash
# curl -o /tmp/Old.pkg https://downloads.example.com/old.pkg
# installer -pkg /tmp/Old.pkg -target /
echo "curl -o x.pkg url && installer -pkg x.pkg"
```
