import asyncio
import sys

from utils import (
    MAX_CONCURRENCY,
    UNAVAILABLE,
    get_cached,
    is_error,
    log,
    save_to_cache,
)


BASE_URL = "http://localhost:5000"


async def fetch_api(session, url: str) -> dict:
    """Send an async GET request and return the JSON payload."""
    import aiohttp

    try:
        async with session.get(url) as response:
            if response.status != 200:
                print(
                    f"Warning: HTTP {response.status} from {url}",
                    file=sys.stderr,
                )
                return dict(UNAVAILABLE)
            return await response.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as error:
        print(f"Warning: {url} failed: {error!r}", file=sys.stderr)
        return dict(UNAVAILABLE)


async def cached_fetch(session, service: str, ip: str) -> dict:
    cached = get_cached(service, ip)
    if cached is not None:
        log(f"[+] {service}: using cached data")
        return cached

    data = await fetch_api(session, f"{BASE_URL}/{service}/{ip}")
    if not is_error(data):
        save_to_cache(service, ip, data)
    return data


async def query_virustotal(session, ip: str) -> dict:
    log("[+] Querying VirusTotal...")
    return await cached_fetch(session, "virustotal", ip)


async def query_shodan(session, ip: str) -> dict:
    log("[+] Querying Shodan...")
    return await cached_fetch(session, "shodan", ip)


async def query_abuseipdb(session, ip: str) -> dict:
    log("[+] Querying AbuseIPDB...")
    return await cached_fetch(session, "abuseipdb", ip)


async def _limited(semaphore, coroutine):
    async with semaphore:
        return await coroutine


async def gather_intel(ip: str, semaphore=None) -> list:
    """Query VirusTotal, Shodan and AbuseIPDB concurrently."""
    import aiohttp

    if semaphore is None:
        semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        return await asyncio.gather(
            _limited(semaphore, query_virustotal(session, ip)),
            _limited(semaphore, query_shodan(session, ip)),
            _limited(semaphore, query_abuseipdb(session, ip)),
        )
