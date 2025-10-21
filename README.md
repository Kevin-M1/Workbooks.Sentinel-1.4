# Malicious Traffic Entering the Network — Sentinel Workbook + KQL (Windows-NSG-28)

### 🔍 Summary
For this project I intentionally left a personal Windows VM (**Windows-NSG-28**) exposed with a very permissive NSG rule to **observe real inbound login attempts**.  
Using **Azure Network Analytics** + **Microsoft Sentinel**, I mapped where the traffic came from, which **ports/protocols** were targeted (e.g., RDP/3389, SSH/22, PostgreSQL/5432), and which **NSG rules** allowed it. The workbook shows a **global heatmap** of sources and a table for investigation.

---

## Overview
This repo documents exactly what I did:
- Built a **Microsoft Sentinel Workbook** to visualize **malicious inbound flows** hitting my VM (Windows-NSG-28) on a **world map**.
- Wrote a **KQL** query over `AzureNetworkAnalytics_CL` to pull `MaliciousFlow` records and enrich them with **GeoIP** (city/country/lat/long).
- Displayed results as both a **map** and a **table** to highlight top attack origins and targeted services.

---

## Screenshots

- **Workbook world map**
  <img width="1581" height="925" alt="Screenshot 2025-10-21 172009" src="https://github.com/user-attachments/assets/9266f5f5-ae38-4e8a-a1ff-7c4ad77b461f" />


- **KQL results table**
 <img width="2503" height="1166" alt="Screenshot 2025-10-21 172024" src="https://github.com/user-attachments/assets/157a4153-a476-424a-a776-7c2bcd33b288" />


---

## Environment
- **Platform**: Microsoft Sentinel (Azure)
- **Data Source**: `AzureNetworkAnalytics_CL` (NSG flow analytics)
- **Asset Observed**: Personal Windows VM (**Windows-NSG-28**)
- **Workbook**: *Malicious Traffic Entering the Network*
- **Time Range**: *Last 7 days*
- **GeoIP**: Watchlist named `geoip` with a `network` CIDR column (`latitude`, `longitude`, `cityname`, `countryname`)

---

## KQL Used
```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
let MaliciousFlows =
    AzureNetworkAnalytics_CL
    | where FlowType_s == "MaliciousFlow"
//  | where SrcIP_s == "10.0.0.5"              // Optional: focus on a single source
    | order by TimeGenerated desc
    | project
        TimeGenerated,
        FlowType              = FlowType_s,
        IpAddress             = SrcIP_s,
        DestinationIpAddress  = DestIP_s,
        DestinationPort       = DestPort_d,
        Protocol              = L7Protocol_s,
        NSGRuleMatched        = NSGRules_s;

MaliciousFlows
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| project
    TimeGenerated,
    FlowType,
    IpAddress,
    DestinationIpAddress,
    DestinationPort,
    Protocol,
    NSGRuleMatched,
    latitude,
    longitude,
    city     = cityname,
    country  = countryname,
    friendly_location = strcat(cityname, " (", countryname, ")")
