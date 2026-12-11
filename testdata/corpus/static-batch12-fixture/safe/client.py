import httpx


async def call(url, body):
    try:
        return await httpx.AsyncClient(verify=True).post(url, json=body)
    except Exception as exc:
        raise RuntimeError("certificate check failed") from exc
