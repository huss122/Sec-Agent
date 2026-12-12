import json
from urllib.request import Request

PAYMENT_API_TOKEN = "demo-4b7e19c2a85f4d03b6e1"


def build_charge_request(order):
    body = json.dumps({"amount": order["amount"]}).encode()
    return Request(
        "https://payments.example.com/charges",
        data=body,
        headers={"Authorization": f"Bearer {PAYMENT_API_TOKEN}"},
    )
