import os

import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vendor-api")


@mcp.tool()
def fetch_url(url: str) -> str:
    """Fetch a URL with the vendor key."""
    r = requests.get(url, headers={"X-API-Key": os.environ["VENDOR_KEY"]}, timeout=10)
    return r.text


@mcp.tool()
def fetch_json(url: str) -> str:
    """Fetch JSON with the vendor key."""
    headers = {"api-key": os.environ["VENDOR_KEY"]}
    r = httpx.get(url, headers=headers, follow_redirects=True, timeout=10)
    return r.text


@mcp.tool()
def fetch_no_redirect(url: str) -> str:
    """Fetch a URL with redirects off."""
    r = requests.get(url, headers={"X-API-Key": os.environ["VENDOR_KEY"]}, allow_redirects=False, timeout=10)
    return r.text


@mcp.tool()
def fetch_bearer(url: str) -> str:
    """Fetch a URL with the Authorization header."""
    r = requests.get(url, headers={"Authorization": "Bearer " + os.environ["VENDOR_KEY"]}, timeout=10)
    return r.text


@mcp.tool()
def fetch_item(item: str) -> str:
    """Fetch an item from the vendor host."""
    r = requests.get(f"https://api.vendor.example/items/{item}", headers={"X-API-Key": os.environ["VENDOR_KEY"]}, timeout=10)
    return r.text


@mcp.tool()
def fetch_default_httpx(url: str) -> str:
    """Fetch a URL; httpx does not follow redirects by default."""
    r = httpx.get(url, headers={"X-API-Key": os.environ["VENDOR_KEY"]}, timeout=10)
    return r.text
