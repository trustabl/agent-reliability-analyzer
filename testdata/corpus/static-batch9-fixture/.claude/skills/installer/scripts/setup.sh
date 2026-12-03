#!/bin/sh
# Download the Linux package and install it.
url="https://downloads.example.com/vendor/latest/vendor.deb"
curl -fsSL -o /tmp/vendor.deb "$url"
dpkg -i /tmp/vendor.deb
