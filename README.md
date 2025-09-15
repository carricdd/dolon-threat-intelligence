# Dolon Advanced Threat Intelligence Platform

*Named after Dolon, the Trojan scout in Homer's Iliad who volunteered for a dangerous nighttime reconnaissance mission to gather intelligence on enemy forces. Like its mythological namesake, this platform ventures into hostile digital territories to collect critical threat intelligence for defensive operations.*

## 🎯 **Mission Statement**

Dolon is a comprehensive threat intelligence platform designed for enterprise cybersecurity operations that delivers **actionable, relationship-driven threat analysis** beyond basic IOC feeds. The platform specializes in **customer-specific threat advisory**, **supply chain risk assessment**, and **strategic threat hunting guidance** through advanced analytics of threat actor behavior, industry specialization, and attack patterns.

## 🚀 **Core Capabilities**

### **🌐 Multi-Source Intelligence Collection**
- **85+ structured data sources** from darknet-resources.md
- **Real-time collection** from ransomware.live, RansomWatch, MISP Galaxy, government feeds
- **2,273+ threat actors** with comprehensive victim data and targeting analysis
- **Cross-source deduplication** and confidence scoring
- **Automated weekly collection** with monitoring and alerting

### **🧠 Advanced Threat Intelligence Engine**
- **Industry specialization analysis** - identify groups that specialize in specific verticals
- **Supply chain risk assessment** - map threat actor overlap between industries (AbbVie → LifeScan style analysis)
- **Geographic targeting patterns** - regional threat actor focus and origin analysis
- **TTP correlation** - attack pattern analysis and threat actor sophistication profiling
- **Customer-specific threat landscapes** - tailored threat assessments for specific organizations

### **🎯 Strategic Threat Advisory**
- **Customer threat assessments** with direct industry threats, geographic risks, and supply chain vulnerabilities
- **Threat hunting prioritization** based on actual threat actor specialization and victim counts
- **Industry-specific intelligence reports** for healthcare, manufacturing, technology, financial services
- **Supply chain contamination analysis** for partner and supplier ecosystem risks
- **Threat landscape evolution** tracking and trend analysis

### **📊 Comprehensive Victim Intelligence**
- **25,000+ victim records** with industry classification and temporal analysis
- **103+ groups with detailed victim counts** and targeting patterns
- **Industry targeting analysis** - Business Services (793 victims), Technology (653), Manufacturing (527)
- **Geographic concentration mapping** - US (2,227 victims), CA (221), GB (220)
- **Temporal pattern analysis** - activity surges, group emergence, and evolution tracking

## 🏗️ **System Architecture**

```
dolon-threat-intelligence/
├── src/
│   ├── database/              # Supabase integration and data models
│   ├── collectors/            # Multi-source data collection engines
│   ├── research/              # Darknet resources parsing and discovery
│   ├── utils/                 # Confidence scoring, API management, logging
│   └── index.js              # Main application entry point
├── scripts/
│   ├── enhanced-ransomware-collector.js        # Primary data collection
│   ├── multi-source-intelligence-collector.js  # Comprehensive source processing
│   ├── advanced-threat-intelligence-engine.js  # Strategic analysis engine
│   ├── victim-focused-analysis.js              # Victim intelligence analysis
│   ├── analyze-threat-actors.js                # Database analysis and reporting
│   └── weekly-intelligence-scheduler.js        # Automated collection scheduling
├── data/
│   └── discovery/darknet-resources.md          # 85+ intelligence sources catalog
├── output/
│   ├── advanced-threat-reports/               # Strategic intelligence reports
│   ├── intelligence-reports/                  # Collection metadata and statistics
│   └── scheduler-logs/                        # Automation logs and monitoring
└── docs/                                      # Comprehensive documentation
```

## 🚀 **Quick Start**

### **Installation & Setup**
```bash
git clone https://github.com/yourusername/dolon-threat-intelligence
cd dolon-threat-intelligence
npm install

# Configure environment
cp .env.example .env.local
# Edit .env.local with Supabase credentials and API keys
```

### **Core Operations**

#### **1. Multi-Source Intelligence Collection**
```bash
# Comprehensive collection from 85+ sources
npm run comprehensive-intel     # Full collection from all structured sources
npm run quick-ransomware       # Fast ransomware.live collection (288 groups)
npm run discover-actors        # Find actors missing from primary sources

# Enhanced collection with victim data
node scripts/enhanced-ransomware-collector.js
node scripts/multi-source-intelligence-collector.js
```

#### **2. Advanced Threat Analysis**
```bash
# Strategic threat intelligence analysis
node scripts/advanced-threat-intelligence-engine.js

# Customer-specific threat assessment (LifeScan example)
node scripts/advanced-threat-intelligence-engine.js --lifescan-example

# Victim-focused intelligence analysis
node scripts/victim-focused-analysis.js

# Database analysis and statistics
node scripts/analyze-threat-actors.js
```

#### **3. Automated Operations**
```bash
# Weekly automated collection (runs Mondays 2:00 AM UTC)
npm run intel-scheduler

# Database health monitoring
npm run database-status

# Manual collection triggers
npm run collect-all-victims
npm run test-api-keys
```

## 📊 **Intelligence Coverage**

### **Threat Actor Database**
- **2,273 total threat actors** (127% increase from baseline)
- **103 groups with victim data** (500% improvement in coverage)
- **16 high-priority active threats** (100+ victims each)
- **Multi-source attribution** with confidence scoring

### **Top Active Threats by Victim Count**
1. **alphv**: 756 victims (healthcare specialist)
2. **bianlian**: 609 victims (business services focus)  
3. **clop**: 477 victims (technology targeting)
4. **blackbasta**: 449 victims (manufacturing focus)
5. **8base**: 411 victims (cross-industry)

### **Industry Specialization Intelligence**
- **Healthcare**: 32 active threat groups, 281 victims tracked
- **Manufacturing**: 35 groups, 527 victims, cross-industry contamination risks
- **Technology**: 50 groups, 653 victims, infrastructure targeting
- **Financial**: 10 groups, 93 victims, specialist focus patterns

### **Supply Chain Risk Patterns**
- **Healthcare ↔ Manufacturing**: 19 shared threat actors
- **Technology ↔ Healthcare**: 21 shared threat actors  
- **Business Services connections** across multiple verticals
- **Cross-industry actors**: alphv, bianlian, clop (5+ industries each)

## 🎯 **Use Cases & Customer Examples**

### **1. Strategic Threat Advisory (LifeScan Example)**
**Customer Profile**: Medical device company with healthcare industry focus
**Supply Chain**: AbbVie partnership, manufacturing suppliers, tech vendors

**Threat Assessment Delivered**:
- **Direct Healthcare Threats**: alphv (756 victims), bianlian (609 victims), everest (239 victims)
- **Supply Chain Risks**: Shared threat actors targeting AbbVie and manufacturing suppliers
- **Geographic Focus**: US-based threats (2,227 victims tracked)
- **Threat Hunting Priorities**: 15 prioritized groups with actionable intelligence

### **2. Industry Threat Landscape Analysis**
- **Vertical-specific reports** for healthcare, manufacturing, technology, financial services
- **Threat actor specialization patterns** (>70% victim focus in specific industries)
- **Geographic targeting analysis** by country and region
- **Temporal trend analysis** - emergence patterns and activity surges

### **3. Supply Chain Contamination Assessment**
- **Cross-industry threat actor mapping** (AbbVie → LifeScan vulnerability analysis)
- **Partner ecosystem risks** based on shared threat actor targeting
- **Supplier security assessment** using threat actor industry specialization
- **Cascading risk analysis** for interconnected business relationships

## 📈 **Advanced Analytics Features**

### **Threat Actor Relationship Mapping**
- **Industry specialization scoring** (>70% victim focus identification)
- **Geographic targeting patterns** with regional specialist identification
- **TTP correlation analysis** and sophistication profiling
- **Cross-industry contamination risk** assessment

### **Temporal Pattern Analysis**
- **Activity surge detection** and trend analysis
- **Group emergence tracking** by year (2025: 21 new groups, 2024: 24 groups)
- **Evolution pattern analysis** and threat actor lifecycle tracking
- **Recent activity monitoring** (30/90 day windows)

### **Customer-Specific Intelligence**
- **Direct industry threat assessment** with victim count prioritization
- **Geographic risk analysis** based on customer location
- **Supply chain vulnerability mapping** using partner/supplier industry data
- **Threat hunting prioritization** with confidence-weighted scoring

## 🔧 **Data Sources & Integration**

### **Primary Intelligence Sources (85+)**
- **Ransomware Tracking**: ransomware.live, RansomWatch GitHub, RansomLook
- **Threat Intelligence**: MISP Galaxy (2,902+ actors), comprehensive tracking spreadsheets
- **Government Feeds**: CISA Known Exploited Vulnerabilities, official advisories
- **Community Sources**: GitHub threat intel repos, community-maintained databases
- **Commercial APIs**: VirusTotal, Shodan, OTX, Hybrid Analysis (39 configured keys)

### **Database Architecture (Supabase)**
- **threat_actors**: Comprehensive group profiles with victim data and targeting analysis
- **victims**: Real-time victim tracking with industry and geographic classification
- **iocs**: Indicators of Compromise with confidence scoring and attribution
- **incidents**: Breach correlation data and attack pattern analysis
- **companies**: Victim organization profiles and industry classification

## 🛡️ **Security & Privacy**

### **API Key Management**
- **Secure storage** in `API-KEYS-SECURE.md` (git ignored)
- **39 configured API keys** with validation and health monitoring
- **Rate limiting** and provider limit compliance
- **Key rotation support** with testing validation

### **Data Handling Standards**
- **No PII collection** - focus on threat intelligence only
- **Confidence scoring** for reliability-based data weighting
- **Legal compliance** - only public and government sources
- **Test data filtering** - automatic removal of fake/sample data

## 📊 **Operational Metrics**

### **Collection Performance**
- **85+ sources processed** in 5-30 minutes per run
- **21,846 victim posts** processed from ransomware.live
- **16,072 additional posts** from RansomWatch GitHub
- **95%+ success rate** with retry logic and fallback mechanisms

### **Data Quality Standards**
- **Multi-source validation** with cross-reference verification
- **Confidence scoring** (Government 99% → Community 70% → Automated 50%)
- **Deduplication accuracy** across all sources
- **Weekly freshness** with delta change tracking

## 🚀 **Development & Customization**

### **Adding New Intelligence Sources**
1. Add structured data URL to `data/discovery/darknet-resources.md`
2. System automatically detects and processes new sources
3. No code changes required for standard JSON/CSV formats
4. Custom parsers available for specialized formats

### **Customer Profile Integration**
```javascript
const customerProfile = {
  name: 'YourCompany',
  industry: 'Healthcare',
  subIndustry: 'Medical Devices', 
  geography: 'US',
  partners: [{ name: 'PartnerCorp', industry: 'Manufacturing' }],
  suppliers: [{ name: 'TechVendor', industry: 'Technology' }]
};

await engine.generateAdvancedThreatIntelligence(customerProfile);
```

### **Report Customization**
- **Industry-specific templates** for healthcare, manufacturing, technology, financial
- **Customer branding integration** for threat advisory deliverables
- **Export formats**: JSON, CSV, PDF reports, executive summaries
- **Automated scheduling** with email delivery integration

## 📞 **Support & Documentation**

- **Comprehensive Documentation**: `/docs/` directory with detailed guides
- **API Reference**: Database schema and integration patterns
- **Troubleshooting Guide**: Common issues and resolution procedures  
- **Performance Optimization**: Scaling and tuning recommendations

## 🔮 **Roadmap & Future Enhancements**

### **Planned Features**
- **Real-time victim tracking** with live leak site monitoring
- **IoC correlation engine** linking threat actors to specific indicators
- **Attribution engine** with cross-reference attack pattern analysis
- **Dashboard interface** with interactive threat visualization
- **Machine learning models** for threat actor behavior prediction

### **Enterprise Integration**
- **SIEM platform connectors** (Splunk, Sentinel, QRadar)
- **Threat intelligence platforms** (MISP, OpenCTI, ThreatConnect)
- **Security orchestration** (SOAR) integration capabilities
- **Custom API development** for enterprise data access

---

**Dolon Threat Intelligence Platform** - Delivering actionable threat intelligence through advanced analytics, relationship mapping, and customer-focused threat advisory services.

*For enterprise inquiries, custom intelligence requirements, or integration support, contact the development team.*