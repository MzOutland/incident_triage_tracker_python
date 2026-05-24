from enum import Enum

class AlertType(Enum):
    LOGIN_FAILURE      = "login_failure"
    LOGIN_SUCCESS      = "login_success"
    FILE_HASH_DETECTED = "file_hash_detected"
    DNS_QUERY          = "dns_query"
    PORT_SCAN          = "port_scan"

class Alert:
    def __init__(self, date, alert_type, asset, indicator):
        self.date = date
        self.alert_type = alert_type
        self.asset = asset
        self.indicator = indicator
        self.classification = self._classify_indicator()

    def severity(self):
        if self.alert_type == AlertType.FILE_HASH_DETECTED:
            return "HIGH"
        elif self.alert_type in [AlertType.PORT_SCAN, AlertType.DNS_QUERY]:
            return "MEDIUM"
        else:
            return "LOW"

    def _classify_indicator(self):
        ip = self.indicator
        parts = ip.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            if ip.startswith("10.") or ip.startswith("192.168."):
                return "internal"
            return "external"
        return "N/A"
    
    def __str__(self):
        return f"{self.date} [{self.severity()}] {self.alert_type.value} on {self.asset} -> {self.indicator} ({self.classification})"

with open("alerts.txt", "r", encoding="utf-8") as f:
    lines = f.read().splitlines()

print(f"Loaded {len(lines)} alerts.")

records = []
for line in lines:
    date, alert_type_str, asset, indicator = line.split(",")
    alert_type = AlertType(alert_type_str)
    records.append((date, alert_type, asset, indicator))

print(records[0])

alerts = []
for date, alert_type, asset, indicator in records:
    alerts.append(Alert(date, alert_type, asset, indicator))

print(alerts[0].alert_type, alerts[0].severity())

high = medium = low = 0
internal = external = not_applicable = 0

for a in alerts:
    sev = a.severity()
    if sev == "HIGH":
        high += 1
    elif sev == "MEDIUM":
        medium += 1
    else:
        low += 1

    if a.classification == "internal":
        internal += 1
    elif a.classification == "external":
        external += 1
    else:
        not_applicable += 1

print("\n=== Summary ===")
print(f"HIGH: {high}")
print(f"MEDIUM: {medium}")
print(f"LOW: {low}")
print(f"Internal: {internal}")
print(f"External: {external}")
print(f"N/A: {not_applicable}")

with open("incident_summary.txt", "w", encoding="utf-8") as out:
    out.write("Incident Triage Summary\n")
    out.write("======================\n")
    out.write(f"Total alerts: {len(alerts)}\n")
    out.write(f"HIGH: {high}\n")
    out.write(f"MEDIUM: {medium}\n")
    out.write(f"LOW: {low}\n")
    out.write(f"Internal: {internal}\n")
    out.write(f"External: {external}\n")
    out.write(f"N/A: {not_applicable}\n")
    
print("\n=== All Alerts ===")
for a in alerts:
    print(a) 