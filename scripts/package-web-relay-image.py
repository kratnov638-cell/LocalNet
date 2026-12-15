"""Package only the signed-off Linux relay executable as an OCI image archive."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile


def digest(payload):
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def add_file(archive, name, data, mode=0o644):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.mode = mode
    archive.addfile(member, io.BytesIO(data))


def tar_bytes(entries):
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, payload, mode in entries:
            add_file(archive, name, payload, mode)
    return target.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="0.1.4")
    args = parser.parse_args()
    version = args.version
    if not version or not all(c in "0123456789." for c in version):
        parser.error("Use a numeric version tag.")
    directory = Path(__file__).resolve().parents[1] / "target" / "latest"
    name = "localnet-web-relay-linux-amd64"
    executable = (directory / name).read_bytes()
    checksums = {}
    for line in (directory / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        checksum, item = line.split("  ", 1)
        checksums[item] = "sha256:" + checksum
    if digest(executable) != checksums.get(name):
        parser.error("The built relay does not match the bundle manifest.")
    if executable[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", executable, 18)[0] != 62:
        parser.error("The relay must be a Linux amd64 executable.")
    raw_layer = tar_bytes([("localnet-web-relay", executable, 0o755)])
    layer = gzip.compress(raw_layer, mtime=0)
    config = encode({"architecture":"amd64","os":"linux","config":{
        "User":"65532:65532","Entrypoint":["/localnet-web-relay"],
        "Cmd":["-listen","0.0.0.0:10000","-behind-tls-edge"],
        "ExposedPorts":{"10000/tcp":{}},
    },"rootfs":{"type":"layers","diff_ids":[digest(raw_layer)]}})
    def descriptor(media, payload):
        return {"mediaType":media,"size":len(payload),"digest":digest(payload)}
    manifest_type = "application/vnd.oci.image.manifest.v1+json"
    manifest = encode({"schemaVersion":2,"mediaType":manifest_type,
        "config":descriptor("application/vnd.oci.image.config.v1+json",config),
        "layers":[descriptor("application/vnd.oci.image.layer.v1.tar+gzip",layer)]})
    index = encode({"schemaVersion":2,"manifests":[{
        **descriptor(manifest_type,manifest),
        "platform":{"os":"linux","architecture":"amd64"},
        "annotations":{"org.opencontainers.image.ref.name":version},
    }]})
    output = directory.parent / "relay-image"
    output.mkdir(exist_ok=True)
    archive = output / ("localnet-web-relay-" + version + "-oci.tar")
    content = tar_bytes([
        ("oci-layout",encode({"imageLayoutVersion":"1.0.0"}),0o644),
        ("index.json",index,0o644),
        *((f"blobs/sha256/{digest(blob)[7:]}",blob,0o644) for blob in (manifest,config,layer)),
    ])
    if archive.exists() and archive.read_bytes() != content:
        parser.error("An image already exists with this tag and different contents.")
    archive.write_bytes(content)
    # Verify the unpacked image contains only the executable and no secrets.
    with tarfile.open(archive,mode="r") as oci:
        read = lambda payload: oci.extractfile(f"blobs/sha256/{digest(payload)[7:]}").read()
        for blob in (manifest,config,layer):
            assert digest(read(blob)) == digest(blob)
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(read(layer))),mode="r") as single:
            assert single.getnames() == ["localnet-web-relay"]
            assert single.getmember("localnet-web-relay").mode == 0o755
            assert digest(single.extractfile("localnet-web-relay").read()) == digest(executable)
        assert not json.loads(read(config))["config"].get("Env")
    print(f"Verified {archive.name}; image digest {digest(manifest)}")


if __name__ == "__main__":
    main()
