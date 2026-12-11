#!/usr/bin/env python3
import requests

BASE_URL = "http://localhost:5000"


def query_virustotal(ip: str) -> dict:
    url = f"{BASE_URL}/virustotal/{ip}"

    try:
        response = requests.get(url, timeout=5)
    except requests.exceptions.ConnectionError as error:
        raise requests.exceptions.ConnectionError(
            f"Could not connect to VirusTotal API at {url}"
        ) from error
    except requests.exceptions.Timeout as error:
        raise requests.exceptions.Timeout(
            f"VirusTotal API at {url} did not respond in time"
        ) from error

    if response.status_code != 200:
        raise requests.HTTPError(
            f"Unexpected status code {response.status_code} from {url}",
            response=response,
        )

    return response.json()


if __name__ == "__main__":
    print(query_virustotal("1.2.3.4"))
