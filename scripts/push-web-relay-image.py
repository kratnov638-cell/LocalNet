"""Upload the verified LocalNet relay artifact to an existing private Docker Hub repo."""
import argparse
import base64
import getpass
import hashlib
import json
from pathlib import Path
import re
import sys
import socket
import ssl
import subprocess
from email.parser import BytesHeaderParser
import tarfile
import urllib.error
import urllib.parse
import urllib.request

HUB = "https://hub.docker.com"
AUTH = "https://auth.docker.io"
REGISTRY = "https://registry-1.docker.io"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def windows_docker_auth(req, data, allowed, stage):
    # Schannel validates the Windows trust chain and hostname. Auth payloads
    # go through stdin, never the command line, a file, or curl's output log.
    settings = ["url = " + json.dumps(req.full_url), "request = " + json.dumps(req.get_method())]
    for name, value in req.header_items():
        settings.append("header = " + json.dumps(name + ": " + value))
    if data is not None:
        settings.append("data-binary = " + json.dumps(data.decode("ascii")))
    args = ["curl.exe", "-q", "--proto", "=https", "--silent", "--show-error",
            "--connect-timeout", "8", "--max-time", "15", "--suppress-connect-headers",
            "--dump-header", "-", "--config", "-"]
    # Retry only temporary network errors, never certificate or credential errors.
    # Hub token requests and registry authorization do not change the repository.
    command_input = ("\n".join(settings)+"\n").encode("ascii")
    for attempt in range(3):
        try:
            proc = subprocess.run(args + (["--ipv4"] if attempt < 2 else []), input=command_input,
                                  capture_output=True, timeout=19, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"{stage}: Windows HTTPS request failed ({type(error).__name__}) at {req.host}.") from None
        if proc.returncode not in {7, 28, 52, 55, 56} or attempt == 2:
            break
        print(f"{stage}: temporary network problem; retrying ({attempt + 2}/3).", flush=True)
    if proc.returncode:
        # Never pass through provider error text which may include sensitive input.
        message = {6:"DNS lookup failed",7:"connection failed",28:"connection timed out",
                   35:"TLS connection failed",60:"TLS verification failed"}.get(proc.returncode,"HTTPS request failed")
        raise RuntimeError(f"{stage}: {message} at {req.host} (curl {proc.returncode}).")
    remaining = proc.stdout
    while True:
        head, sep, body = remaining.partition(b"\r\n\r\n")
        if not sep:
            head, sep, body = remaining.partition(b"\n\n")
        status = re.match(rb"HTTP/\S+ +(\d{3})", head)
        if not sep or not status:
            raise RuntimeError(f"{stage}: Windows returned an unexpected HTTP response.")
        code = int(status.group(1))
        if code < 200:
            remaining = body
            continue
        if code not in allowed:
            raise RuntimeError(f"{stage}: HTTP {code} from {req.host} ({req.get_method()}).")
        lines = head.splitlines(keepends=True)
        return BytesHeaderParser().parsebytes(b"".join(lines[1:])), body

def request(url, method="GET", headers=None, data=None, allowed=(200,), stage="registry"):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    if sys.platform == "win32" and req.host in {"hub.docker.com", "auth.docker.io"}:
        return windows_docker_auth(req, data, allowed, stage)
    try:
        with OPENER.open(req, timeout=30) as reply:
            if reply.status not in allowed:
                raise RuntimeError(f"{stage}: unexpected HTTP {reply.status} at {req.host}.")
            return reply.headers, reply.read(1024 * 1024)
    except urllib.error.HTTPError as error:
        if error.code in allowed:
            with error:
                return error.headers, b""
        raise RuntimeError(f"{stage}: HTTP {error.code} from {req.host} ({method}).") from None
    except (urllib.error.URLError, OSError) as error:
        issue = error.reason if isinstance(error, urllib.error.URLError) else error
        detail = "TLS verification failed" if isinstance(issue, ssl.SSLCertVerificationError) else (
            "TLS connection failed" if isinstance(issue, ssl.SSLError) else (
            "DNS lookup failed" if isinstance(issue, socket.gaierror) else (
            "connection timed out" if isinstance(issue, TimeoutError) else (
            f"connection failed ({type(issue).__name__})"))))
        raise RuntimeError(f"{stage}: {detail} at {req.host}.") from None


def parse_response(payload, stage):
    try:
        value = json.loads(payload)
    except (ValueError, UnicodeError):
        raise RuntimeError(f"{stage}: Docker Hub returned a non-JSON response.") from None
    if not isinstance(value, dict):
        raise RuntimeError(f"{stage}: unexpected response format.")
    return value


def response_token(payload, fields, stage):
    value = parse_response(payload, stage)
    for field in fields:
        token = value.get(field)
        if isinstance(token, str) and token and not any(c.isspace() for c in token):
            return token
    raise RuntimeError(f"{stage}: Docker did not return an access token.")


def digest(payload):
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def read_image(version):
    image = Path(__file__).resolve().parents[1] / "target" / "relay-image" / f"localnet-web-relay-{version}-oci.tar"
    with tarfile.open(image, "r") as archive:
        def get(name):
            info = archive.getmember(name)
            if not info.isfile() or info.size > 24 * 1024 * 1024:
                raise RuntimeError("Unexpected OCI member.")
            with archive.extractfile(info) as file:
                return file.read()

        def blob(desc):
            checksum = desc["digest"]
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", checksum):
                raise RuntimeError("Invalid OCI digest.")
            payload = get("blobs/sha256/" + checksum[7:])
            if digest(payload) != checksum or len(payload) != desc["size"]:
                raise RuntimeError("Image content does not match its OCI digest.")
            return payload

        index = json.loads(get("index.json"))
        if len(index["manifests"]) != 1:
            raise RuntimeError("Expected one relay image.")
        entry = index["manifests"][0]
        if entry.get("annotations", {}).get("org.opencontainers.image.ref.name") != version:
            raise RuntimeError("The OCI image tag does not match the requested version.")
        payload = blob(entry)
        manifest = json.loads(payload)
        if len(manifest["layers"]) != 1:
            raise RuntimeError("Expected one relay layer.")
        return payload, [blob(manifest["config"]), blob(manifest["layers"][0])]


def private_repo(repo, headers):
    _, data = request(HUB + "/v2/namespaces/" + repo.replace("/", "/repositories/", 1), headers=headers, stage="Repository privacy check")
    if parse_response(data, "Repository privacy check").get("is_private") is not True:
        raise RuntimeError("Repository privacy could not be verified. No upload will proceed.")


def registry_location(base, location):
    u = urllib.parse.urlsplit(urllib.parse.urljoin(REGISTRY + base, location))
    if u.scheme != "https" or u.netloc != "registry-1.docker.io" or not u.path.startswith(base + "/blobs/uploads/") or u.fragment:
        raise RuntimeError("Refusing to send credentials to an unexpected registry URL.")
    return u


def publish(repo, user, pat, manifest, blobs, version):
    _, body = request(HUB + "/v2/auth/token", "POST", {"Content-Type":"application/json"},
                      json.dumps({"identifier":user,"secret":pat}).encode(), stage="Docker Hub login")
    hub_auth = {"Authorization":"Bearer " + response_token(body, ("access_token",), "Docker Hub login")}
    private_repo(repo, hub_auth)
    print("Docker Hub login OK; repository is private. Requesting registry access.", flush=True)
    basic = base64.b64encode((user + ":" + pat).encode()).decode()
    query = urllib.parse.urlencode({"service":"registry.docker.io","scope":f"repository:{repo}:pull,push"})
    _, body = request(AUTH + "/token?" + query, headers={"Authorization":"Basic " + basic}, stage="Registry authorization")
    auth = {"Authorization":"Bearer " + response_token(body, ("token","access_token"), "Registry authorization")}
    base = "/v2/" + repo
    print("Registry authorization OK. Uploading the relay image.", flush=True)
    for payload in blobs:
        checksum = digest(payload)
        headers, _ = request(REGISTRY + base + "/blobs/" + checksum, "HEAD", auth, allowed=(200,404))
        if headers.get("Docker-Content-Digest") == checksum:
            continue
        headers, _ = request(REGISTRY + base + "/blobs/uploads/", "POST", auth, b"", allowed=(202,))
        u = registry_location(base, headers.get("Location", ""))
        values = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        if any(key == "digest" for key, _ in values):
            raise RuntimeError("Unexpected registry upload state.")
        url = urllib.parse.urlunsplit(u._replace(query=urllib.parse.urlencode(values+[("digest",checksum)])))
        head, _ = request(url, "PUT", {**auth,"Content-Type":"application/octet-stream"}, payload, allowed=(201,))
        if head.get("Docker-Content-Digest") != checksum:
            raise RuntimeError("Registry blob digest did not match.")
    label = REGISTRY + base + "/manifests/" + version
    found, _ = request(label,"HEAD",{**auth,"Accept":MANIFEST},allowed=(200,404))
    existing = found.get("Docker-Content-Digest")
    if existing is not None and existing != digest(manifest):
        raise RuntimeError("Refusing to overwrite an existing tag with different content.")
    if existing is None:
        request(label,"PUT",{**auth,"Content-Type":MANIFEST},manifest,allowed=(201,))
    head, _ = request(label,"HEAD",{**auth,"Accept":MANIFEST})
    if head.get("Docker-Content-Digest") != digest(manifest):
        raise RuntimeError("Registry image digest did not match.")
    private_repo(repo,hub_auth)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("--version", default="0.1.4")
    parser.add_argument("--check-image", action="store_true", help="Validate the image offline; never ask for credentials.")
    parser.add_argument("--token-stdin", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*", args.repository):
        parser.error("Expected a Docker Hub owner/repository.")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", args.version):
        parser.error("Expected a numeric major.minor.patch image tag.")
    manifest, blobs = read_image(args.version)
    print("Validated image digest:", digest(manifest), flush=True)
    if args.check_image:
        return
    user = args.repository.split("/")[0]
    if args.token_stdin:
        pat = sys.stdin.readline(300).strip()
    else:
        if not sys.stdin.isatty():
            raise RuntimeError("Run this in your own PowerShell window.")
        pat = getpass.getpass("Docker Hub temporary Read & Write token (hidden): ").strip()
    if not re.fullmatch(r"dckr_pat_[A-Za-z0-9_-]+", pat):
        raise RuntimeError("Expected a Docker Hub personal access token, not your password.")
    publish(args.repository,user,pat,manifest,blobs,args.version)
    print(f"Verified private image: docker.io/{args.repository}:{args.version}")
    print(f"Immutable reference: docker.io/{args.repository}@{digest(manifest)}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, urllib.error.URLError, KeyError, ValueError, tarfile.TarError) as error:
        # Never echo HTTP request bodies or arbitrary server error responses.
        print(str(error) if isinstance(error,RuntimeError) else "Image validation or registry connection failed.",file=sys.stderr)
        sys.exit(1)
