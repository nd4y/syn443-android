"""Static parity for pinned public route diagnostic contracts; no Kotlin execution."""
import hashlib
import json
import re


API = "support-assigned-route-diagnostic-device-openapi.json"
SCHEMA = "support-assigned-route-diagnostic.schema.json"
SOURCES = (
    "core/identity/src/main/kotlin/io/syn443/identity/SupportRouteDiagnosticDelivery.kt",
    "core/identity/src/main/kotlin/io/syn443/identity/AuthProtocol.kt",
    "core/policy/src/main/kotlin/io/syn443/policy/VerifiedAssignedRouteDiagnosticPermit.kt",
    "core/policy/src/main/kotlin/io/syn443/policy/AssignedRouteReference.kt",
)


def require(value):
    if not value:
        raise ValueError("Assigned route diagnostic contract mismatch")


def capture(source, pattern):
    values = re.findall(pattern, source, re.S)
    require(len(values) == 1)
    return values[0]


def words(source):
    return set(re.findall(r'"([A-Za-z][A-Za-z0-9_]*)"', source))


def closed(schema, fields):
    require(schema["type"] == "object" and schema["additionalProperties"] is False)
    require(set(schema["required"]) == set(schema["properties"]) == fields)
    require(len(schema["required"]) == len(fields))


def verify(root):
    lock = json.loads((root / "contracts/lock.json").read_text(encoding="utf-8"))
    for name in (API, SCHEMA):
        digest = lock["files"].get(name, "")
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None)
        require(hashlib.sha256((root / "contracts/v1" / name).read_bytes()).hexdigest() == digest)
    api = json.loads((root / "contracts/v1" / API).read_bytes())
    schema = json.loads((root / "contracts/v1" / SCHEMA).read_bytes())
    delivery, protocol, permit, reference = ((root / path).read_text(encoding="utf-8") for path in SOURCES)

    def constant(source, name):
        raw = capture(source, r"\bconst val " + name + r" = ([^\n]+)").strip()
        return json.loads(raw.replace("_", "").removesuffix("L")) if not raw.startswith('"') else json.loads(raw)

    offer_path, result_path = (constant(delivery, name) for name in ("OFFER_PATH", "RESULT_PATH"))
    document, offer_limit = (constant(delivery, name) for name in ("MAX_DOCUMENT_BYTES", "MAX_OFFER_BYTES"))
    require(document == constant(permit, "MAX_DOCUMENT_BYTES"))
    require(offer_path != result_path and set(api["paths"]) == {offer_path, result_path})
    for path, limit in ((offer_path, offer_limit), (result_path, document)):
        require(set(api["paths"][path]) == {"post"})
        operation = api["paths"][path]["post"]
        require(operation["x-syn443-max-request-bytes"] == document)
        require(operation["x-syn443-max-success-response-bytes"] == limit)
        require(operation["security"] == [{"deviceDPoP": []}])
        require(operation["requestBody"]["required"] is True)
        require(set(operation["requestBody"]["content"]) == {"application/json"})
    offer, result = (api["paths"][path]["post"] for path in (offer_path, result_path))
    require(offer["requestBody"]["content"]["application/json"]["schema"] ==
            {"type": "object", "additionalProperties": False, "maxProperties": 0})
    require("content" not in offer["responses"]["204"] and "204" not in result["responses"])
    components = api["components"]["schemas"]
    for operation, model in ((offer, "DeviceOffer"), (result, "DeviceReceipt")):
        require(operation["responses"]["200"]["content"]["application/json"]["schema"] ==
                {"$ref": "#/components/schemas/" + model})
    require(result["requestBody"]["content"]["application/json"]["schema"] ==
            {"$ref": "#/components/schemas/DeviceResult"})

    command_fields = words(capture(permit, r"commandFields = setOf\((.*?)\)"))
    closed(components["Command"], command_fields)
    closed(components["DeviceOffer"], words(capture(protocol,
           r"fun supportRouteDiagnosticOffer\(.*?document.keys == setOf\((.*?)\)")))
    closed(components["DeviceReceipt"], words(capture(protocol,
           r"fun supportRouteDiagnosticResult\(.*?receipt.keys == setOf\((.*?)\)")))
    submission = delivery.split("class SupportRouteDiagnosticSubmission ", 1)[1]
    closed(components["DeviceResult"], set(re.findall(r'put\("([A-Za-z]+)"', submission)))
    check_min, check_max = capture(delivery, r"signedCheckCount in ([0-9]+)\.\.([0-9]+)")
    checks = components["DeviceResult"]["properties"]["checks"]
    require((checks["minItems"], checks["maxItems"]) == (int(check_min), int(check_max)))
    require(components["DeviceOffer"]["properties"]["permit"]["maxLength"] == constant(permit, "MAX_JWS_BYTES"))
    action = constant(delivery, "ACTION")
    for name in ("Command", "DeviceResult", "DeviceReceipt"):
        require(components[name]["properties"]["action"] == {"const": action})
    closed(schema, {"schemaVersion", "action", "targetDevice", "ttlSeconds", "routeRef"})
    closed(schema["$defs"]["reference"], words(capture(reference, r"private val fields = setOf\((.*?)\)")))
    require(schema["$defs"]["revision"]["maximum"] == constant(permit, "MAX_INTEGER"))
    require(schema["properties"]["action"] == {"const": action})
    require(schema["properties"]["routeRef"] == {"$ref": "#/$defs/reference"})
    require(components["Command"]["properties"]["routeRef"] == {"$ref": SCHEMA + "#/$defs/reference"})
