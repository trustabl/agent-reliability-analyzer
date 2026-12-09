import requests

def test_auth():
    return requests.get("https://crm.example.test", headers={"Authorization": "Bearer zz11yy22xx33ww44vv55"})
