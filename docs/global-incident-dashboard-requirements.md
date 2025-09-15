# Global Incident Dashboard & Advanced Intelligence Platform
**Dolon Threat Intelligence Platform - Phase 2 Requirements**  
**Version:** 2.0  
**Date:** September 2, 2025

---

## 🌍 EXECUTIVE SUMMARY

Building on the successful implementation of real-time IoC collection and ransomware victim tracking, Phase 2 focuses on creating a comprehensive global incident visualization dashboard with advanced OSINT integration for rapid threat assessment and customer-specific risk analysis.

### Core Objectives
1. **Global Incident Mapping** - Interactive world map showing announced security incidents
2. **Multi-Source Aggregation** - "Throw all data in a big pile" approach with intelligent deduplication
3. **Advanced Search & Filtering** - Industry-specific and customer-specific incident queries
4. **OSINT Company Profiling** - Automated company intelligence gathering and attack surface mapping
5. **Rapid Threat Assessment** - Real-time analysis when news breaks affecting clients

---

## 🎯 PHASE 2 REQUIREMENTS

### 1. GLOBAL INCIDENT MAPPING DASHBOARD

#### Interactive World Map Features
- **Geographic Visualization**: Real-time incident plotting by coordinates/country
- **Incident Clustering**: Smart grouping for high-density regions
- **Timeline Controls**: Date range filtering and temporal visualization
- **Incident Severity**: Color-coded markers (Critical, High, Medium, Low)
- **Zoom Capabilities**: Country → State/Province → City level detail
- **Heat Map Mode**: Incident density visualization by region

#### Dashboard Components
```
┌─────────────────────────────────────────────────────────────┐
│  GLOBAL INCIDENT DASHBOARD                                  │
├─────────────────┬───────────────────────────────────────────┤
│  FILTERS        │  INTERACTIVE WORLD MAP                    │
│                 │                                           │
│ □ Industry      │  🔴 Critical (Hospitals, Gov)            │
│ □ Threat Group  │  🟠 High (Enterprise)                    │
│ □ Date Range    │  🟡 Medium (SMB)                         │
│ □ Country       │  🟢 Low (Informational)                  │
│ □ Attack Type   │                                           │
│                 │  [Zoom Controls] [Layer Toggle]          │
├─────────────────┼───────────────────────────────────────────┤
│  RECENT         │  INCIDENT DETAILS PANEL                  │
│  INCIDENTS      │                                           │
│                 │  Company: XYZ Healthcare                 │
│ • Hospital A    │  Industry: Healthcare                    │
│ • Bank B        │  Location: Austin, TX                    │
│ • School C      │  Threat: LockBit                         │
│                 │  Timeline: Discovered 2025-09-01         │
└─────────────────┴───────────────────────────────────────────┘
```

### 2. MULTI-SOURCE DATA AGGREGATION SYSTEM

#### "Big Pile" Data Collection Strategy
The platform will continuously ingest from all available sources, creating a comprehensive raw dataset before processing:

##### Primary Sources (Already Implemented)
- ✅ **ransomware.live** - Ransomware victims
- ✅ **Abuse.ch feeds** - IoCs and malware data
- ✅ **CISA KEV** - Government vulnerability data
- ✅ **Feodo Tracker** - C2 infrastructure

##### Additional Sources (To Implement)
- **Government Sources**
  - HHS Breach Reports (healthcare.gov)
  - State AG Breach Notifications (CA, NY, TX, MA, etc.)
  - SEC 8-K filings (cybersecurity disclosures)
  - CISA Alerts and Advisories
  - FBI IC3 Complaints

- **Commercial Threat Intel**
  - Have I Been Pwned API
  - Shodan API (infrastructure scanning)
  - VirusTotal API (malware analysis)
  - AlienVault OTX (Open Threat Exchange)

- **News & Media Sources**
  - Google News API (cybersecurity keywords)
  - Reddit API (r/cybersecurity, r/sysadmin)
  - Twitter/X API (security researchers, CISOs)
  - Security news RSS feeds (KrebsOnSecurity, BleepingComputer, etc.)

- **Dark Web & Leak Sites**
  - Automated breach forum monitoring
  - Ransomware leak site tracking
  - Telegram channel monitoring
  - Clear web paste sites (Pastebin, etc.)

#### Data Aggregation Architecture
```
┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐
│   RAW DATA      │  │  PROCESSING     │  │  UNIFIED DB     │
│   COLLECTION    │→ │   ENGINE        │→ │   (Searchable)  │
│                 │  │                 │  │                 │
│ • APIs          │  │ • Deduplication │  │ • Company Info  │
│ • Web Scraping  │  │ • Normalization │  │ • Incidents     │
│ • RSS Feeds     │  │ • Enrichment    │  │ • IoCs          │
│ • Manual Input  │  │ • Validation    │  │ • Relationships │
└─────────────────┘  └─────────────────┘  └─────────────────┘
```

### 3. UNIFIED BREACH DATABASE WITH DEDUPLICATION

#### Database Schema Design
```sql
-- Core Incident Table
incidents (
  id UUID PRIMARY KEY,
  company_name VARCHAR,
  normalized_name VARCHAR, -- For deduplication
  industry VARCHAR,
  country_code VARCHAR(2),
  coordinates POINT, -- Lat/Long for mapping
  discovery_date TIMESTAMP,
  announcement_date TIMESTAMP,
  incident_type VARCHAR, -- ransomware, data_breach, etc.
  threat_actor VARCHAR,
  estimated_records INTEGER,
  severity ENUM('critical', 'high', 'medium', 'low'),
  status ENUM('active', 'resolved', 'monitoring'),
  sources JSONB, -- Array of source attributions
  confidence_score INTEGER, -- 1-100
  created_at TIMESTAMP,
  updated_at TIMESTAMP
);

-- Company Profiles (OSINT Data)
company_profiles (
  id UUID PRIMARY KEY,
  company_name VARCHAR,
  domain VARCHAR,
  industry VARCHAR,
  employees_count INTEGER,
  revenue BIGINT,
  locations JSONB, -- Array of office locations
  attack_surface JSONB, -- Domains, IPs, technologies
  social_media JSONB, -- LinkedIn, Twitter profiles
  key_personnel JSONB, -- C-level executives
  technologies JSONB, -- Software, platforms used
  suppliers JSONB, -- Third-party relationships
  last_updated TIMESTAMP
);
```

#### Intelligent Deduplication System
- **Company Name Matching**: Fuzzy matching algorithms for variations
- **Cross-Source Correlation**: Same incident from multiple sources
- **Temporal Analysis**: Similar incidents within timeframes
- **Geographic Clustering**: Same location + timeframe analysis
- **Confidence Scoring**: Multi-source validation increases confidence

### 4. ADVANCED SEARCH & FILTERING SYSTEM

#### Search Interface
```
┌─────────────────────────────────────────────────────────────┐
│  ADVANCED INCIDENT SEARCH                                  │
├─────────────────────────────────────────────────────────────┤
│  [Search Box: "Healthcare Austin ransomware 2025"]         │
├─────────────────────────────────────────────────────────────┤
│  FILTERS                                                    │
│                                                             │
│  Industry: [Healthcare ▼] [Financial ▼] [Government ▼]     │
│  Geography: [Country ▼] [State ▼] [City ▼]                 │
│  Date Range: [2025-01-01] to [2025-09-02]                  │
│  Threat Actor: [LockBit ▼] [ALPHV ▼] [Qilin ▼]            │
│  Severity: [Critical] [High] [Medium] [Low]                │
│  Status: [Active] [Resolved] [Monitoring]                  │
│                                                             │
│  CUSTOMER-SPECIFIC FILTERS                                  │
│  □ Direct Competitors                                       │
│  □ Same Industry Vertical                                   │
│  □ Same Geographic Region                                   │
│  □ Similar Company Size                                     │
│  □ Shared Technology Stack                                  │
│  □ Common Suppliers/Vendors                                 │
└─────────────────────────────────────────────────────────────┘
```

#### Query Capabilities
- **Full-text search** across all incident data
- **Boolean operators** (AND, OR, NOT)
- **Wildcard matching** for partial names
- **Date range queries** with relative dates
- **Geospatial queries** (within X miles of location)
- **Similarity search** (companies like X)
- **Risk correlation** (incidents affecting similar entities)

### 5. OSINT COMPANY PROFILING SYSTEM

#### Automated Intelligence Gathering
For each company involved in an incident, automatically collect:

##### Public Information Sources
- **Corporate Data**
  - SEC filings and financial reports
  - LinkedIn company profiles and employee data
  - Glassdoor reviews and employee insights
  - Crunchbase funding and investment data

- **Digital Footprint Analysis**
  - Domain registration and DNS records
  - SSL certificate analysis
  - Shodan/Censys infrastructure scans
  - GitHub repository analysis
  - Social media presence mapping

- **Technology Stack Identification**
  - Job posting analysis for required skills
  - Web technology fingerprinting
  - Cloud provider identification
  - Software vendor relationships

##### Attack Surface Mapping
```
Company: "Regional Medical Center"
├── Domains
│   ├── Primary: regionalmedical.com
│   ├── Subdomains: portal.*, mail.*, vpn.*
│   └── Related: [foundation.*, research.*]
├── IP Ranges
│   ├── ASN: AS12345 - Regional Medical
│   └── Addresses: 10 public IPs identified
├── Technologies
│   ├── Web: Apache, PHP, WordPress
│   ├── Email: Office 365
│   ├── EHR: Epic Systems
│   └── Security: Firewall vendor TBD
├── Personnel
│   ├── CIO: John Smith (LinkedIn)
│   ├── CISO: Jane Doe (Twitter: @janedoe_sec)
│   └── IT Team: 15 employees identified
└── Suppliers
    ├── IT Services: ABC Tech Solutions
    ├── Cloud: Microsoft Azure
    └── Security: XYZ Security Corp
```

### 6. RAPID THREAT ASSESSMENT ENGINE

#### Automated News Monitoring & Analysis
When breaking cybersecurity news is detected:

1. **News Detection**
   - Google Alerts for company names + "breach", "hack", "ransomware"
   - RSS feed monitoring from security news sites
   - Social media monitoring for trending security incidents

2. **Company Identification & Enrichment**
   - Extract company name from news articles
   - Query OSINT profile database
   - If not found, trigger automated OSINT collection

3. **Customer Impact Assessment**
   - Check if affected company is a direct client
   - Identify clients in same industry/region
   - Analyze clients with similar attack surface
   - Assess supply chain relationships

4. **Automated Threat Brief Generation**
```
THREAT ASSESSMENT ALERT
Company: XYZ Healthcare
Industry: Healthcare - Hospital Systems
Location: Austin, TX

CLIENT IMPACT:
□ Direct Client: No
■ Industry Match: 3 healthcare clients
■ Geographic: 2 clients in Texas
■ Technology: 1 client uses same EHR system

THREAT DETAILS:
Attack Type: Ransomware (LockBit 3.0)
Discovery: 2025-09-02 08:30 EST
Public: 2025-09-02 14:15 EST
Estimated Records: 150,000 patient records

RECOMMENDATIONS:
1. Alert TX healthcare clients immediately
2. Review EHR security configurations
3. Monitor for similar attack patterns
4. Prepare incident response playbooks
```

---

## 🏗️ TECHNICAL ARCHITECTURE

### Backend Components
- **Data Ingestion Layer**: Multi-source APIs and scrapers
- **Processing Engine**: Real-time data normalization and deduplication
- **Graph Database**: Company relationships and attack surface mapping
- **Search Engine**: Elasticsearch for full-text and faceted search
- **Geospatial Engine**: PostGIS for location-based queries
- **ML Pipeline**: Threat pattern recognition and company similarity

### Frontend Components
- **Interactive Map**: Leaflet.js or Mapbox GL
- **Dashboard Framework**: React + D3.js for visualizations
- **Search Interface**: Advanced filtering and query builder
- **Alert System**: Real-time notifications and threat briefs
- **Export Tools**: PDF reports, CSV data, API endpoints

### Infrastructure Requirements
- **High-Volume Storage**: Multi-TB database for historical data
- **Real-Time Processing**: Stream processing for live data feeds
- **API Rate Limiting**: Respectful source data collection
- **Caching Layer**: Redis for frequently accessed data
- **Backup & Archive**: Long-term data retention strategy

---

## 📊 SUCCESS METRICS

### Data Collection Goals
- **Source Coverage**: 25+ active data sources
- **Global Coverage**: Incidents from 100+ countries
- **Data Freshness**: <1 hour from source to dashboard
- **Deduplication Accuracy**: >95% duplicate detection
- **Company Profiles**: 10,000+ automatically profiled entities

### User Experience Goals
- **Search Response Time**: <2 seconds for complex queries
- **Map Load Time**: <5 seconds for global view
- **Alert Generation**: <30 minutes for breaking news
- **Data Accuracy**: >98% verified incident details
- **Customer Relevance**: >90% relevant threat assessments

---

## 🎯 IMPLEMENTATION ROADMAP

### Phase 2A: Foundation (Weeks 1-4)
- [ ] Design unified database schema
- [ ] Implement multi-source data ingestion
- [ ] Build deduplication algorithms
- [ ] Create basic search functionality

### Phase 2B: Visualization (Weeks 5-8)
- [ ] Develop interactive world map
- [ ] Build dashboard framework
- [ ] Implement filtering system
- [ ] Add real-time data updates

### Phase 2C: Intelligence (Weeks 9-12)
- [ ] OSINT company profiling system
- [ ] Automated threat assessment engine
- [ ] Customer impact analysis
- [ ] Alert and notification system

### Phase 2D: Enhancement (Weeks 13-16)
- [ ] Advanced analytics and ML
- [ ] API development for integrations
- [ ] Mobile-responsive interface
- [ ] Performance optimization

---

This comprehensive platform will transform Dolon from a threat intelligence collector into a complete situational awareness and rapid response system, providing unparalleled visibility into the global cyber threat landscape with immediate relevance to specific clients and industries.