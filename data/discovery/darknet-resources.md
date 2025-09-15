# Breach and Ransomware Tracking Resources

*Last Updated: August 01, 2025*

This comprehensive list contains active resources for tracking cybersecurity breaches, ransomware attacks, and threat intelligence. Resources are categorized by type and include status information where available.

## Active Ransomware & Breach Tracking Websites

### Real-Time Ransomware Monitoring
- **Ransomware.live** - https://www.ransomware.live
  - Status: âœ… Active (continuously updated)
  - Features: Monitors 100+ ransomware groups, victim listings, real-time updates
  - API: Available
  - Data: JSON feeds available

- **RansomWatch (telemetry.ltd)** - https://ransomwatch.telemetry.ltd
  - Status: âš ï¸ Stopped updating as of June 16, 2025
  - Features: Transparent ransomware claim tracker
  - Note: Historical data still valuable

### Commercial Breach Intelligence Services
- **BreachSense** - https://www.breachsense.com
  - Status: âœ… Active (Commercial)
  - Features: Dark web monitoring, real-time breach detection
  - Data Sources: Tor sites, criminal forums, marketplaces

- **StealthMole** - https://www.stealthmole.com
  - Status: âœ… Active (Commercial)
  - Features: Ransomware monitoring, dark web threat intelligence
  - Real-time alerts and customizable notifications

- **FalconFeeds.io** - https://falconfeeds.io
  - Status: âœ… Active (Commercial)
  - Features: Ransomware leak site monitoring, threat intelligence feeds
  - Data: Structured threat intelligence, API integration

- **Intel 471** - https://intel471.com
  - Status: âœ… Active (Enterprise)
  - Features: Cyber underground monitoring, breach mitigation
  - Data Sources: Marketplaces, leak blogs, instant messaging platforms

### Free/Open Source Breach Databases
- **Privacy Rights Clearinghouse** - https://privacyrights.org/data-breaches
  - Status: âœ… Active
  - Features: Searchable database of publicly reported breaches
  - Coverage: U.S. government agency breach notifications

- **DeHashed** - https://dehashed.com
  - Status: âœ… Active (Freemium)
  - Features: Search engine for leaked credentials and breach data
  - API: Available for bulk queries

- **BreachAware** - https://breachaware.com
  - Status: âœ… Active
  - Features: Breach exposure monitoring, third-party risk assessment
  - Public Scan: Free tier available

## GitHub Repositories

### Active Ransomware Tracking Projects
- **joshhighet/ransomwatch** - https://github.com/joshhighet/ransomwatch
  - Status: âœ… Active
  - Features: Transparent ransomware claim tracker, automated scraping
  - Outputs: JSON feeds, web interface
  - Last Update: Regularly maintained

- **JMousqueton/ransomware.live** - https://github.com/JMousqueton/ransomware.live
  - Status: âœ… Active
  - Features: Fork of ransomwatch with enhancements
  - API: Available
  - Data: JSON format victim data

- **RansomLook/RansomLook** - https://github.com/RansomLook/RansomLook
  - Status: âœ… Active
  - Features: Multi-threaded scraping, Flask web interface
  - Database: Valkey (Redis fork)
  - Notifications: Email, RocketChat, Telegram

### Breach Hunting & OSINT Tools
- **4m3rr0r/BreachHunter** - https://github.com/4m3rr0r/BreachHunter
  - Status: âœ… Active
  - Features: OSINT tool using DeHashed API
  - Search: Email, passwords, usernames, IP addresses
  - Output: Organized result files

- **Ekultek/WhatBreach** - https://github.com/Ekultek/WhatBreach
  - Status: âœ… Active
  - Features: Multi-API breach search tool
  - APIs: HaveIBeenPwned, DeHashed, Hunter.io
  - Database: Download capabilities

- **khast3x/h8mail** - https://github.com/khast3x/h8mail
  - Status: âœ… Active
  - Features: Email OSINT and breach hunting
  - APIs: Multiple premium services supported
  - Output: CSV, JSON formats

- **v4resk/BreachCheck** - https://github.com/v4resk/BreachCheck
  - Status: âœ… Active
  - Features: Password breach search via BreachDirectory API
  - Usage: Personal breach checking

### Threat Intelligence Platforms
- **OpenCTI-Platform/opencti** - https://github.com/OpenCTI-Platform/opencti
  - Status: âœ… Active
  - Features: Open source threat intelligence platform
  - Standards: STIX2 compliant
  - Integration: MISP, TheHive, MITRE ATT&CK

- **MISP/MISP** - https://github.com/MISP/MISP
  - Status: âœ… Active
  - Features: Threat intelligence sharing platform
  - Community: Large user base
  - Standards: Multiple format support

- **infobloxopen/threat-intelligence** - https://github.com/infobloxopen/threat-intelligence
  - Status: âœ… Active
  - Features: Curated IOCs from cyber campaigns
  - Format: CSV and JSON (MISP compatible)
  - Data: High-interest threat indicators

### Historical/Legacy Projects
- **PaulSec/ransomware-tracker** - https://github.com/PaulSec/ransomware-tracker
  - Status: âŒ Archived (ransomwaretracker.abuse.ch discontinued)
  - Features: Python API for abuse.ch tracker
  - Note: Historical reference only

- **cablej/ransomwhere** - https://github.com/cablej/ransomwhere
  - Status: âš ï¸ Limited Updates
  - Features: Open ransomware payment tracker
  - Focus: Cryptocurrency payment tracking

### Comprehensive Security Tool Collections
- **0x4D31/awesome-threat-detection** - https://github.com/0x4D31/awesome-threat-detection
  - Status: âœ… Active
  - Features: Curated list of threat detection tools
  - Categories: Multiple security domains

- **hslatman/awesome-threat-intelligence** - https://github.com/hslatman/awesome-threat-intelligence
  - Status: âœ… Active
  - Features: Comprehensive threat intelligence resources
  - Content: Tools, feeds, frameworks

## Specialized Tracking Resources

### Mobile Applications
- **Ransomware Monitor (iOS)** - Available via TestFlight
  - Status: âœ… Active (Awaiting App Store approval)
  - Features: Aggregates data from RansomwareLive, RansomLook, RansomWatch
  - Cost: Free
  - Platform: iOS only

### Government & Official Sources
- **CISA StopRansomware** - https://www.cisa.gov/stopransomware
  - Status: âœ… Active
  - Features: Official ransomware alerts and IOCs
  - Updates: Regular advisory releases

- **HHS HC3 Reports** - Published via official channels
  - Status: âœ… Active
  - Features: Healthcare sector ransomware tracking
  - Data: Top 10 most active groups, sector-specific analysis

### Commercial Threat Intelligence Feeds
- **SecurityScorecard Intelligence Feeds**
  - Integration: SIEM, SOAR, TIP compatible
  - Sources: 200+ dark web sources

- **Recorded Future Threat Intelligence**
  - Real-time threat data streams
  - IOCs, TTPs, threat actor profiles

## API Endpoints & Data Feeds

### JSON Data Feeds
- **ransomwatch.telemetry.ltd/posts** - Ransomware victim posts (âš ï¸ Deprecated)
- **ransomwatch.telemetry.ltd/groups** - Ransomware group information (âš ï¸ Deprecated)
- **api.ransomware.live** - Active API for current victim data

### Database Formats
- Most repositories provide data in:
  - JSON format for programmatic access
  - CSV exports for analysis
  - STIX/TAXII for threat intelligence platforms
  - SQLite databases for local storage

## Implementation Notes

### For Automated Monitoring
1. **Primary Sources**: Focus on ransomware.live and active GitHub repositories
2. **API Integration**: Use JSON feeds for real-time monitoring
3. **Backup Sources**: Maintain multiple data sources for redundancy
4. **Update Frequency**: Most active sources update multiple times daily

### For Research & Analysis
1. **Historical Data**: Privacy Rights Clearinghouse for long-term trends
2. **Technical Details**: GitHub repositories provide source code access
3. **Commercial Intelligence**: Consider paid services for enhanced coverage
4. **Cross-Validation**: Use multiple sources to verify breach information

### Data Quality Considerations
- **False Positives**: Verify breach claims through multiple sources
- **Timeliness**: Some free sources may have delays compared to commercial feeds
- **Coverage**: No single source captures all ransomware activity
- **Attribution**: Some sources may lack detailed attribution information

## Conclusion

The landscape of breach tracking resources is rapidly evolving. While ransomwhat.telemetry.ltd has ceased updates, numerous alternatives provide comprehensive coverage. The most reliable approach combines multiple sources, including:

1. **Real-time monitoring**: ransomware.live for current activity
2. **Open source intelligence**: Active GitHub repositories for transparency
3. **Commercial feeds**: For enhanced coverage and analysis
4. **Government sources**: For official IOCs and advisories

Regular monitoring of these resources, combined with automated data collection via APIs, provides the most comprehensive view of the current breach and ransomware landscape.

## Additional Surface Web Threat Intelligence Sources

### Comprehensive Breach & Victim Tracking Databases

- **Have I Been Pwned** - https://haveibeenpwned.com
  - Status: ✅ Active
  - Features: Email/domain breach checking, paste monitoring
  - API: Available for integration
  - Coverage: 600+ million pwned accounts from 600+ breaches
  - Industry Data: Breach details include affected organizations
  - Victim Tracking: Organization names, employee impact assessments

- **IntelligenceX** - https://intelx.io
  - Status: ✅ Active (Freemium)
  - Features: Search engine for breached data, dark web content
  - API: Available for automated queries
  - Coverage: Paste sites, breach databases, document leaks
  - Victim Details: Company profiles, employee data exposure

- **Snusbase** - https://snusbase.com
  - Status: ✅ Active (Paid)
  - Features: Comprehensive breach database search
  - Coverage: 15+ billion records
  - Data Types: Emails, usernames, passwords, phone numbers
  - Industry Focus: Corporate email domain analysis

### Threat Actor & Group Intelligence

- **MITRE ATT&CK** - https://attack.mitre.org
  - Status: ✅ Active
  - Features: Comprehensive threat actor profiles
  - Coverage: 140+ threat groups with detailed TTPs
  - Industry Targeting: Sector-specific attack patterns
  - Group Profiles: Attribution, campaigns, techniques used

- **Malpedia** - https://malpedia.caad.fkie.fraunhofer.de
  - Status: ✅ Active
  - Features: Malware and threat actor encyclopedia
  - Coverage: 4,000+ malware families
  - Attribution: Links malware to threat groups
  - Family Trees: Malware evolution and variants

- **APTNotes** - https://github.com/aptnotes/data
  - Status: ✅ Active
  - Features: Curated APT reports and threat intelligence
  - Coverage: 5,000+ APT reports
  - Attribution: Group activity timelines
  - Industry Analysis: Sector targeting patterns

- **ThaiCERT Threat Group Cards** - https://apt.thaicert.or.th/cgi-bin/aptgroups.cgi
  - Status: ✅ Active
  - Features: Visual threat group profiles
  - Coverage: Major APT groups
  - Attribution: Country of origin, targets
  - TTPs: Detailed technique analysis

### Industry Vertical Breach Tracking

- **Healthcare Breach Report Tool (HHS)** - https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf
  - Status: ✅ Active
  - Industry Focus: Healthcare sector breaches
  - Victim Details: Affected individuals, breach types
  - Compliance: HIPAA breach notifications
  - Timeline: Historical breach data back to 2009

- **Attorney General Data Breach Notifications** - State-specific portals
  - **California** - https://oag.ca.gov/privacy/databreach/list
  - **New York** - https://ag.ny.gov/bureau/internet-privacy-bureau
  - **Massachusetts** - https://www.mass.gov/lists/data-breach-notifications
  - **Texas** - https://www.texasattorneygeneral.gov/consumer-protection/identity-theft/data-breach-notifications
  - Status: ✅ Active (varies by state)
  - Industry Data: Detailed victim profiles, industry sectors
  - Compliance: State breach notification laws

- **SEC Cybersecurity Disclosures** - https://www.sec.gov/edgar/searchedgar/cybersecurity.htm
  - Status: ✅ Active
  - Industry Focus: Public companies, financial sector
  - Victim Details: Material cybersecurity incidents
  - Impact Analysis: Business impact assessments

### News & Intelligence Aggregators

- **The Cyber Express** - https://thecyberexpress.com
  - Status: ✅ Active
  - Features: Daily cybersecurity news, breach coverage
  - Victim Tracking: Company profiles, incident timelines
  - Industry Analysis: Sector-specific threat reports

- **Cyberscoop** - https://cyberscoop.com
  - Status: ✅ Active
  - Features: Government and enterprise cybersecurity news
  - Incident Coverage: Detailed breach analysis
  - Actor Profiles: Threat group coverage

- **Bleeping Computer** - https://www.bleepingcomputer.com
  - Status: ✅ Active
  - Features: Technical malware analysis, breach reports
  - Victim Tracking: Company incident coverage
  - Group Analysis: Ransomware group profiles

- **SecurityWeek** - https://www.securityweek.com
  - Status: ✅ Active
  - Features: Enterprise security news, incident reports
  - Industry Focus: Sector-specific coverage
  - Threat Intelligence: Actor activity reports

### Specialized Ransomware Intelligence

- **ID Ransomware** - https://id-ransomware.malwarehunterteam.com
  - Status: ✅ Active
  - Features: Ransomware identification tool
  - Coverage: 1,000+ ransomware families
  - Group Attribution: Links samples to threat groups
  - Victim Support: Decryption tool recommendations

- **Ransomware Overview** - https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g
  - Status: ✅ Active
  - Features: Comprehensive ransomware group tracking
  - Maintainer: @VK_Intel
  - Coverage: Active groups, leak sites, contact methods
  - Victim Data: Recent attacks, industry targeting

- **Conti Leaks** - https://github.com/ContiLeaks/ContiLeaks
  - Status: ✅ Archived (Historical Value)
  - Features: Internal Conti ransomware group communications
  - Intelligence Value: Group operations, victim negotiations
  - Historical Reference: Insight into ransomware business model

### Dark Web & Underground Monitoring (Surface Access)

- **DarkTracer** - https://darktracer.com
  - Status: ✅ Active (Commercial)
  - Features: Dark web monitoring, breach alerts
  - Victim Tracking: Real-time leak site monitoring
  - Industry Analysis: Sector targeting reports

- **Digital Shadows SearchLight** - https://www.digitalshadows.com/searchlight
  - Status: ✅ Active (Commercial)
  - Features: Dark web intelligence, brand monitoring
  - Coverage: Criminal forums, marketplaces, leak sites
  - Victim Alerts: Company-specific monitoring

### Government & Law Enforcement Sources

- **FBI Internet Crime Report** - https://www.ic3.gov/Media/PDF/AnnualReport/
  - Status: ✅ Active (Annual)
  - Features: Comprehensive cybercrime statistics
  - Industry Data: Sector-specific loss reports
  - Victim Demographics: Geographic and industry breakdowns

- **CISA Known Exploited Vulnerabilities** - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - Status: ✅ Active
  - Features: Actively exploited vulnerability tracking
  - Threat Context: Links to active campaigns
  - Victim Protection: Priority patching guidance

- **NCSC Threat Reports** - https://www.ncsc.gov.uk/section/threat-reports/all
  - Status: ✅ Active
  - Features: UK government threat intelligence
  - Industry Focus: Critical national infrastructure
  - Actor Analysis: State-sponsored threat groups

### API-Accessible Intelligence Feeds

- **VirusTotal Intelligence** - https://www.virustotal.com/gui/intelligence-overview
  - Status: ✅ Active (Commercial)
  - Features: Malware intelligence, threat hunting
  - API: Comprehensive threat data
  - Attribution: Sample-to-group correlations
  - IoCs: File hashes, URLs, domains, IP addresses

- **Shodan** - https://www.shodan.io
  - Status: ✅ Active
  - Features: Internet-connected device scanning
  - Victim Context: Exposed systems and services
  - Industry Mapping: Critical infrastructure exposure
  - IoCs: IP addresses, open ports, SSL certificates

- **Censys** - https://censys.io
  - Status: ✅ Active
  - Features: Internet asset discovery and monitoring
  - Attack Surface: Organization exposure analysis
  - Certificate Monitoring: SSL/TLS certificate tracking
  - IoCs: IP addresses, domains, certificates, JA3 fingerprints

### Comprehensive IoC & Threat Intelligence Feeds

- **Abuse.ch Feeds** - https://abuse.ch/
  - **MalwareBazaar** - https://bazaar.abuse.ch/api/
    - Status: ✅ Active (Free API)
    - IoCs: Malware hashes (MD5, SHA1, SHA256), file names
    - Features: Malware samples, YARA rules, family attribution
    - Format: JSON API, CSV exports
  
  - **URLhaus** - https://urlhaus.abuse.ch/api/
    - Status: ✅ Active (Free API)
    - IoCs: Malicious URLs, domains, payloads
    - Features: URL categorization, malware family links
    - Format: JSON API, CSV exports
  
  - **ThreatFox** - https://threatfox.abuse.ch/api/
    - Status: ✅ Active (Free API)
    - IoCs: IOCs with context and attribution
    - Features: Malware family association, confidence scoring
    - Format: JSON API with detailed metadata

- **AlienVault OTX (AT&T Cybersecurity)** - https://otx.alienvault.com/api
  - Status: ✅ Active (Free/Commercial)
  - IoCs: IPs, domains, URLs, file hashes, YARA rules
  - Features: Pulse-based threat intelligence, community contributions
  - Attribution: Links to threat actors and campaigns
  - API: RESTful with comprehensive IoC metadata

- **Malware Information Sharing Platform (MISP)** - https://www.misp-project.org/feeds/
  - Status: ✅ Active (Community/Commercial feeds)
  - IoCs: All STIX/TAXII IoC types
  - Features: Threat actor attribution, campaign tracking
  - Format: MISP JSON, STIX/TAXII compliant
  - Feeds: 100+ community and commercial feeds

- **IBM X-Force Exchange** - https://exchange.xforce.ibmcloud.com/api
  - Status: ✅ Active (Freemium)
  - IoCs: IPs, URLs, domains, file hashes
  - Features: Reputation scoring, geolocation data
  - Attribution: Threat actor and malware family links
  - API: RESTful with detailed threat context

- **RiskIQ PassiveTotal** - https://www.riskiq.com/products/passivetotal/
  - Status: ✅ Active (Commercial)
  - IoCs: Domains, IPs, SSL certificates, WHOIS data
  - Features: Passive DNS, infrastructure mapping
  - Attribution: Actor infrastructure tracking
  - Historical: Time-based IoC evolution

### Open Source Threat Intelligence Feeds

- **CIRCL.lu Feeds** - https://www.circl.lu/services/misp-feeds/
  - Status: ✅ Active
  - IoCs: OSINT-derived IoCs, botnet trackers
  - Format: MISP format feeds
  - Features: Daily updates, categorized by threat type

- **Bambenek Consulting Feeds** - https://osint.bambenekconsulting.com/feeds/
  - Status: ✅ Active
  - IoCs: C2 domains, DGA domains, IP addresses
  - Features: Botnet tracking, DGA analysis
  - Format: CSV feeds updated multiple times daily

- **Malware Domain List** - https://www.malwaredomainlist.com/
  - Status: ✅ Active
  - IoCs: Malicious domains and URLs
  - Features: Domain categorization, historical data
  - Format: Various (hosts file, CSV, XML)

- **Zeus Tracker (abuse.ch)** - https://zeustracker.abuse.ch/
  - Status: ⚠️ Legacy (Historical value)
  - IoCs: Zeus banking trojan C2s, configs
  - Features: Historical Zeus campaign data
  - Format: CSV, RSS feeds

- **Feodo Tracker (abuse.ch)** - https://feodotracker.abuse.ch/
  - Status: ✅ Active
  - IoCs: Emotet/Feodo C2 infrastructure
  - Features: Real-time botnet tracking
  - Format: JSON API, CSV exports

### Malware Sample & Analysis Sources

- **Hybrid Analysis** - https://www.hybrid-analysis.com/api
  - Status: ✅ Active (Freemium)
  - IoCs: File hashes, network indicators from sandbox analysis
  - Features: Dynamic analysis reports, YARA rules
  - Attribution: Malware family classification
  - API: RESTful with detailed analysis data

- **Joe Sandbox** - https://www.joesecurity.org/joe-sandbox-cloud
  - Status: ✅ Active (Commercial)
  - IoCs: Behavioral indicators, network artifacts
  - Features: Advanced sandbox analysis, IoC extraction
  - Format: JSON/XML reports with structured IoCs

- **Any.run** - https://any.run/
  - Status: ✅ Active (Freemium)
  - IoCs: Interactive sandbox analysis results
  - Features: Real-time malware analysis
  - API: Limited free tier, comprehensive paid API

- **Intezer Analyze** - https://analyze.intezer.com/api
  - Status: ✅ Active (Freemium)
  - IoCs: Genetic malware analysis results
  - Features: Code reuse detection, family attribution
  - API: RESTful with detailed genetic analysis

### Government & Official IoC Sources

- **CISA Cybersecurity Advisories** - https://www.cisa.gov/cybersecurity-advisories
  - Status: ✅ Active
  - IoCs: Government-validated threat indicators
  - Features: Critical infrastructure focus, attribution
  - Format: Structured threat reports with IoC lists

- **FBI Flash Alerts** - https://www.ic3.gov/PSA
  - Status: ✅ Active
  - IoCs: Law enforcement validated indicators
  - Features: Active threat campaigns, actor attribution
  - Format: PDF reports with IoC appendices

- **ACSC Threat Bulletins** - https://www.cyber.gov.au/acsc/threat-intelligence-bulletins
  - Status: ✅ Active
  - IoCs: Australian government threat intelligence
  - Features: APT campaign analysis, IoC lists
  - Format: PDF with structured IoC sections

### Specialized Threat Actor IoC Feeds

- **ThaiCERT IoC Feed** - https://www.thaicert.or.th/downloads/files/
  - Status: ✅ Active
  - IoCs: APT-focused indicators
  - Features: Detailed threat actor profiles with IoCs
  - Format: CSV/JSON feeds

- **Team Cymru Feeds** - https://team-cymru.com/community-services/
  - Status: ✅ Active
  - IoCs: Botnet tracking, malware hashes
  - Features: C2 infrastructure, DGA domains
  - Format: Multiple formats available

- **Spamhaus Feeds** - https://www.spamhaus.org/zen/
  - Status: ✅ Active
  - IoCs: Malicious IP addresses, domains
  - Features: Reputation-based blocking lists
  - Format: DNS-based and file-based feeds

### Commercial Threat Intelligence Platforms

- **Recorded Future** - https://www.recordedfuture.com/
  - Status: ✅ Active (Enterprise)
  - IoCs: Comprehensive threat intelligence with IoCs
  - Features: Predictive analysis, risk scoring
  - API: Full-featured threat intelligence platform

- **ThreatConnect** - https://threatconnect.com/
  - Status: ✅ Active (Commercial)
  - IoCs: Collaborative threat intelligence
  - Features: IoC correlation, campaign tracking
  - API: RESTful with advanced analytics

- **Anomali ThreatStream** - https://www.anomali.com/products/threatstream
  - Status: ✅ Active (Commercial)
  - IoCs: Aggregated threat intelligence feeds
  - Features: Machine learning correlation, STIX/TAXII
  - API: Comprehensive threat intelligence platform

### Cryptocurrency & Dark Web IoCs

- **Bitcoin Abuse Database** - https://www.bitcoinabuse.com/api
  - Status: ✅ Active
  - IoCs: Cryptocurrency addresses linked to crimes
  - Features: Ransomware payment tracking
  - API: RESTful API for address lookups

- **Blockchain.info** - https://blockchain.info/api
  - Status: ✅ Active
  - IoCs: Bitcoin transaction analysis
  - Features: Address clustering, transaction tracing
  - API: Real-time blockchain analysis

### IoC Aggregation & Enrichment Tools

- **MISP Threat Intelligence Sharing Platform**
  - Multiple public instances available
  - Format: STIX/TAXII compliant
  - Features: Collaborative IoC sharing, correlation
  - API: Full-featured REST API

- **OpenCTI Platform**
  - Open source threat intelligence platform
  - Features: Knowledge graph, IoC correlation
  - Format: STIX 2.1 compliant
  - API: GraphQL API

### Industry-Specific Resources

#### Healthcare
- **Healthcare Cybersecurity & Communications Integration Center (HC3)** - https://www.hhs.gov/about/agencies/asa/ocio/hc3/index.html
  - Status: ✅ Active
  - Features: Healthcare sector threat intelligence
  - Reports: Top 10 ransomware groups targeting healthcare
  - Victim Analysis: Impact assessments

#### Financial Services  
- **FS-ISAC** - https://www.fsisac.com
  - Status: ✅ Active (Membership)
  - Features: Financial sector threat sharing
  - Incident Reports: Sector-specific breaches
  - Member Services: Real-time threat alerts

#### Energy/Utilities
- **E-ISAC** - https://www.eisac.com
  - Status: ✅ Active (Membership)
  - Features: Energy sector cybersecurity
  - Threat Reports: Infrastructure targeting
  - Incident Sharing: Sector-specific intelligence

### Incident Response & Forensics Resources

- **Kroll Cyber Incident Reports** - https://www.kroll.com/en/insights/publications/cyber
  - Status: ✅ Active
  - Features: Quarterly threat landscape reports
  - Victim Analysis: Industry breach trends
  - Attribution: Threat group activity analysis

- **CrowdStrike Threat Intelligence** - https://www.crowdstrike.com/resources/reports/
  - Status: ✅ Active
  - Features: Annual threat hunting reports
  - Actor Profiles: Named threat groups (WIZARD SPIDER, etc.)
  - Victim Data: Industry targeting patterns

- **Mandiant Threat Intelligence** - https://www.mandiant.com/resources/blog
  - Status: ✅ Active  
  - Features: APT group research, incident response insights
  - Attribution: Threat group naming (APT1, APT29, etc.)
  - Victim Analysis: Attack methodology breakdowns

### Data Integration Notes

#### For Victim Tracking Database
1. **Primary Identifiers**: Company name, industry vertical (NAICS code)
2. **Incident Details**: Date discovered, attack type, threat group attribution
3. **Impact Metrics**: Records affected, downtime, ransom demanded/paid
4. **Industry Context**: Sector trends, peer comparisons
5. **Timeline Tracking**: Initial access → exfiltration → public disclosure

#### For Threat Actor Database  
1. **Group Profiles**: Aliases, country of origin, active timeframe
2. **TTPs**: MITRE ATT&CK mapping, preferred tools/malware
3. **Targeting**: Industry preferences, geographic focus
4. **Infrastructure**: Known C2 domains, IP ranges, certificates
5. **Communication**: Leak site URLs, negotiation contact methods

#### For Industry Vertical Analysis
1. **Sector Classifications**: Primary/secondary NAICS codes  
2. **Attack Patterns**: Most common initial access vectors by industry
3. **Impact Analysis**: Average dwell time, data types targeted
4. **Regulatory Context**: Compliance requirements, notification timelines
5. **Recovery Metrics**: Business resumption timeframes by sector

#### Automated Collection Priorities
1. **High-frequency sources**: ransomware.live, GitHub repos (daily)
2. **Medium-frequency**: News aggregators, government feeds (weekly)  
3. **Low-frequency**: Annual reports, compliance filings (monthly)
4. **Event-driven**: Breach notifications, security alerts (real-time)

### Quality Assurance Framework

#### Source Reliability Scoring
- **Tier 1**: Government sources, established security vendors
- **Tier 2**: Open source intelligence, verified researchers  
- **Tier 3**: News media, unverified social media
- **Tier 4**: Single-source claims, unattributed reports

#### Data Validation Requirements
1. **Cross-reference**: Minimum 2 sources for attribution claims
2. **Timeline verification**: Incident dates from multiple sources
3. **Impact validation**: Official disclosures vs. threat group claims
4. **False positive flagging**: Known disinformation campaigns
5. **Update tracking**: Source reliability over time
