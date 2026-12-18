import ipaddress
from urllib.parse import urlsplit


def _parts(value):
    text = str(value or "").strip().lower()
    if not text:
        return None
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    candidate = text if "://" in text else "//" + text
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if not host:
        return None
    return {
        "host": host,
        "wildcard": wildcard,
        "port": port,
        "path": (parsed.path or "/").rstrip("/") or "/",
        "raw": str(value or "").strip().casefold(),
    }


def _host_overlap(left, right):
    if left["host"] == right["host"]:
        return left["wildcard"] == right["wildcard"]
    if left["wildcard"] and right["host"].endswith("." + left["host"]):
        return True
    if right["wildcard"] and left["host"].endswith("." + right["host"]):
        return True
    if left["wildcard"] and right["wildcard"]:
        return (
            left["host"].endswith("." + right["host"])
            or right["host"].endswith("." + left["host"])
        )
    try:
        left_net = ipaddress.ip_network(left["host"], strict=False)
        right_net = ipaddress.ip_network(right["host"], strict=False)
        return left_net.version == right_net.version and left_net.overlaps(right_net)
    except ValueError:
        try:
            ip = ipaddress.ip_address(left["host"])
            network = ipaddress.ip_network(right["host"], strict=False)
            return ip.version == network.version and ip in network
        except ValueError:
            try:
                ip = ipaddress.ip_address(right["host"])
                network = ipaddress.ip_network(left["host"], strict=False)
                return ip.version == network.version and ip in network
            except ValueError:
                return False


def _path_overlap(left, right):
    if left == "/" or right == "/":
        return True
    return (
        left == right
        or left.startswith(right + "/")
        or right.startswith(left + "/")
    )


def scope_targets_overlap(scope_identifier, target_identifier):
    left = _parts(scope_identifier)
    right = _parts(target_identifier)
    if left is None or right is None:
        return str(scope_identifier or "").strip().casefold() == str(
            target_identifier or ""
        ).strip().casefold()
    if (
        left["port"] is not None
        and right["port"] is not None
        and left["port"] != right["port"]
    ):
        return False
    return _host_overlap(left, right) and _path_overlap(left["path"], right["path"])
