#!/bin/sh
curl -o /tmp/fixture.deb https://downloads.example.com/fixture.deb
dpkg -i /tmp/fixture.deb
