# Claude Code Configuration for Dolon Advanced Threat Intelligence Platform

This file contains configuration and context for Claude Code when working with the Dolon Advanced Threat Intelligence Platform.

## Project Overview

Dolon is a comprehensive threat intelligence platform designed for enterprise cybersecurity operations that delivers **actionable, relationship-driven threat analysis** beyond basic IOC feeds. Named after the Trojan scout in Homer's Iliad, it ventures into hostile digital territories to collect critical threat intelligence for defensive operations.

The platform specializes in **customer-specific threat advisory**, **supply chain risk assessment**, and **strategic threat hunting guidance** through advanced analytics of threat actor behavior, industry specialization, and attack patterns.

## Key Capabilities

### 🌐 **Multi-Source Intelligence Collection (85+ Sources)**
- **Real-time collection** from ransomware.live, RansomWatch GitHub, MISP Galaxy
- **Government feeds**: CISA Known Exploited Vulnerabilities, official advisories
- **Community sources**: GitHub threat intel repos, comprehensive tracking databases
- **2,273+ threat actors** with comprehensive victim data and targeting analysis
- **25,000+ victim records** with industry classification and temporal analysis
- **Cross-source deduplication** and confidence scoring
- **Automated weekly collection** with monitoring and alerting

### 🧠 **Advanced Threat Intelligence Engine**
- **Industry specialization analysis** - identify groups that specialize in specific verticals (>70% victim focus)
- **Supply chain risk assessment** - map threat actor overlap between industries (AbbVie → LifeScan style analysis)
- **Geographic targeting patterns** - regional threat actor focus and origin analysis
- **TTP correlation** - attack pattern analysis and threat actor sophistication profiling
- **Customer-specific threat landscapes** - tailored threat assessments for specific organizations

### 🎯 **Strategic Threat Advisory Services**
- **Customer threat assessments** with direct industry threats, geographic risks, and supply chain vulnerabilities
- **Threat hunting prioritization** based on actual threat actor specialization and victim counts
- **Industry-specific intelligence reports** for healthcare, manufacturing, technology, financial services
- **Supply chain contamination analysis** for partner and supplier ecosystem risks
- **Threat landscape evolution** tracking and trend analysis

### 📊 **Comprehensive Victim Intelligence (103+ Groups)**
- **103+ groups with detailed victim counts** and targeting patterns (500% improvement over baseline)
- **Industry targeting analysis** - Business Services (793 victims), Technology (653), Manufacturing (527), Healthcare (281)
- **Geographic concentration mapping** - US (2,227 victims), CA (221), GB (220), DE (182)
- **Temporal pattern analysis** - activity surges, group emergence, and evolution tracking
- **16 high-priority active threats** (100+ victims each)

## Architecture

```
dolon-threat-intelligence/
├── src/
│   ├── database/              # Supabase integration and data models
│   │   ├── supabase-client.js           # Primary database interface
│   │   └── check-supabase-data.js       # Database health monitoring
│   ├── collectors/            # Multi-source data collection engines
│   │   └── ransomware-victim-collector.js
│   ├── research/              # Darknet resources parsing and discovery
│   │   └── darknet-resources-parser.js  # 85+ source URL extraction
│   ├── utils/                 # Confidence scoring, API management, logging
│   │   ├── confidence-scoring.js        # Data quality assessment
│   │   ├── api-key-loader.js           # Secure API key management
│   │   └── logger.js                   # Winston logging
│   └── index.js              # Main application entry point
├── scripts/                   # Primary operational scripts
│   ├── enhanced-ransomware-collector.js        # Primary data collection with victim counts
│   ├── multi-source-intelligence-collector.js  # Comprehensive 85+ source processing
│   ├── batch-multi-source-collector.js         # Batch processing for large datasets
│   ├── advanced-threat-intelligence-engine.js  # Strategic analysis engine
│   ├── victim-focused-analysis.js              # Victim intelligence analysis
│   ├── analyze-threat-actors.js                # Database analysis and reporting
│   ├── weekly-intelligence-scheduler.js        # Automated collection scheduling
│   ├── comprehensive-intelligence-orchestrator.js  # Main orchestration system
│   ├── discover-missing-actors.js              # Gap analysis and source discovery
│   ├── quick-collect-ransomware.js            # Fast ransomware.live collection
│   └── collect-all-victims.js                 # Victim data collection
├── data/
│   └── discovery/
│       └── darknet-resources.md          # 85+ intelligence sources catalog
├── output/
│   ├── advanced-threat-reports/         # Strategic intelligence reports
│   ├── intelligence-reports/            # Collection metadata and statistics
│   └── scheduler-logs/                  # Automation logs and monitoring
├── API-KEYS-SECURE.md                   # Secure API key storage (39 keys configured)
└── docs/                                # Comprehensive documentation
```

## Key Commands

### Development and Operations
```bash
npm start                    # Start full platform
npm run dashboard           # Start dashboard server
npm run dev                 # Development mode with auto-reload
npm test                    # Run test suite
npm run lint                # Code linting
npm run build               # Build application
```

### Multi-Source Intelligence Collection
```bash
# Comprehensive collection from 85+ sources
npm run comprehensive-intel     # Full collection from all structured sources
npm run intel-scheduler        # Weekly automated collection (Mondays 2:00 AM UTC)
npm run quick-ransomware       # Fast ransomware.live collection (288 groups)
npm run discover-actors        # Find actors missing from primary sources
npm run collect-all-victims    # Comprehensive victim data collection

# Enhanced collection with victim data
node scripts/enhanced-ransomware-collector.js        # 21,846+ victim posts
node scripts/multi-source-intelligence-collector.js  # All 85+ sources
node scripts/batch-multi-source-collector.js         # Batch processing version
```

### Advanced Threat Analysis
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

### Database and Monitoring
```bash
npm run database-status      # Database health monitoring
npm run test-api-keys       # Validate API key functionality
npm run migrate             # Database migrations
npm run sync                # Data synchronization
```

## Database Schema (Supabase)

### Core Tables
- **threat_actors**: 2,273+ records with comprehensive group profiles, victim data, and targeting analysis
- **victims**: Real-time victim tracking with industry and geographic classification
- **iocs**: Indicators of Compromise with confidence scoring and attribution
- **incidents**: Breach correlation data and attack pattern analysis
- **companies**: Victim organization profiles and industry classification

### Key Data Fields
- **Threat Actors**: group_name, aliases, status, victim_count, first_observed, last_activity, target_industries, target_countries, confidence_score, sophistication_level, metadata
- **Victim Intelligence**: company_name, threat_group, discovered_date, industry, country, confidence_score
- **Targeting Analysis**: industry_breakdown, country_breakdown, specialization_scores, cross_industry_patterns

## Intelligence Sources (85+ Structured Sources)

### High-Reliability Sources
- **Ransomware.live**: 288 groups, 21,846+ victim posts, real-time infrastructure monitoring
- **RansomWatch GitHub**: 16,072+ posts, community-maintained tracking
- **MISP Galaxy**: 2,902+ threat actors from ransomware and threat-actor clusters
- **CISA KEV**: Government vulnerability intelligence with exploitation data

### Community and Research Sources
- **Comprehensive Tracking Spreadsheets**: Community-maintained databases
- **GitHub Threat Intelligence Repositories**: Open source intelligence collections
- **Government Advisory Feeds**: Official threat actor and vulnerability disclosures
- **Commercial API Integration**: 39 configured API keys for enhanced intelligence

### Data Quality Standards
- **Confidence Scoring**: Government (99%) → Commercial (90%) → Community (70%) → Automated (50%)
- **Multi-source validation** with cross-reference verification
- **Test data filtering** to prevent fake/sample data pollution
- **Deduplication accuracy** across all sources with entity resolution

## Current Intelligence Coverage

### Threat Actor Database
- **2,273 total threat actors** (127% increase from 1,000 baseline)
- **103 groups with victim data** (500% improvement from 17 baseline)
- **16 high-priority active threats** (100+ victims each)
- **Multi-source attribution** with confidence scoring

### Top Active Threats by Victim Count
1. **alphv**: 756 victims (healthcare specialist, seized status)
2. **bianlian**: 609 victims (business services focus, active)
3. **clop**: 477 victims (technology targeting, active)
4. **blackbasta**: 449 victims (manufacturing focus, active)
5. **8base**: 411 victims (cross-industry, seized)

### Industry Intelligence
- **Healthcare**: 32 active threat groups, 281 victims tracked
- **Manufacturing**: 35 groups, 527 victims, cross-industry contamination risks
- **Technology**: 50 groups, 653 victims, infrastructure targeting
- **Financial**: 10 groups, 93 victims, specialist focus patterns
- **Business Services**: 42 groups, 793 victims, primary target sector

### Supply Chain Risk Patterns
- **Healthcare ↔ Manufacturing**: 19 shared threat actors
- **Technology ↔ Healthcare**: 21 shared threat actors
- **Business Services connections** across multiple verticals
- **Cross-industry actors**: alphv, bianlian, clop (5+ industries each)

## Development Guidelines

### Code Standards
- **ES6+ Modules**: Use import/export syntax throughout
- **Async/Await**: Prefer async/await over Promises/callbacks
- **Error Handling**: Comprehensive try/catch with Winston logging
- **Configuration**: Environment variables in .env.local
- **Batch Processing**: Use batch operations for large datasets to avoid timeouts

### Multi-Source Collection Best Practices
- **Rate Limiting**: Respect API provider limits with exponential backoff
- **Deduplication**: Use Map-based deduplication for efficient processing
- **Confidence Scoring**: Apply source-based confidence weighting
- **Error Recovery**: Implement retry logic and fallback mechanisms
- **Progress Monitoring**: Use detailed logging for collection tracking

### Database Operations
- **Batch Inserts**: Process records in batches of 50 to avoid timeouts
- **Upsert Operations**: Use insert with update fallback for data freshness
- **Schema Consistency**: Maintain consistent field naming across sources
- **Metadata Preservation**: Store original source data for forensic analysis

## Customer Use Cases

### 1. Strategic Threat Advisory (LifeScan Example)
**Customer Profile**: Medical device company with healthcare industry focus
**Supply Chain**: AbbVie partnership, manufacturing suppliers, tech vendors

**Threat Assessment Output**:
- **Direct Healthcare Threats**: alphv (756 victims), bianlian (609 victims), everest (239 victims)
- **Supply Chain Risks**: Shared threat actors targeting AbbVie and manufacturing suppliers
- **Geographic Focus**: US-based threats (2,227 victims tracked)
- **Threat Hunting Priorities**: 15 prioritized groups with confidence-weighted scoring

### 2. Industry Threat Landscape Analysis
- **Vertical-specific reports** for healthcare, manufacturing, technology, financial services
- **Threat actor specialization patterns** (>70% victim focus in specific industries)
- **Geographic targeting analysis** by country and region
- **Temporal trend analysis** - emergence patterns and activity surges

### 3. Supply Chain Contamination Assessment
- **Cross-industry threat actor mapping** for partner ecosystem vulnerabilities
- **Supplier security assessment** using threat actor industry specialization
- **Cascading risk analysis** for interconnected business relationships
- **Real-world examples**: AbbVie → LifeScan vulnerability correlation

## Advanced Analytics Features

### Threat Actor Relationship Mapping
- **Industry specialization scoring** (>70% victim focus identification)
- **Geographic targeting patterns** with regional specialist identification
- **TTP correlation analysis** and sophistication profiling
- **Cross-industry contamination risk** assessment

### Customer-Specific Intelligence Generation
```javascript
const customerProfile = {
  name: 'LifeScan',
  industry: 'Healthcare',
  subIndustry: 'Medical Devices',
  geography: 'US',
  partners: [{ name: 'AbbVie', industry: 'Healthcare' }],
  suppliers: [{ name: 'TechVendor', industry: 'Technology' }]
};

await engine.generateAdvancedThreatIntelligence(customerProfile);
```

### Report Generation
- **Threat hunting guidance**: JSON reports with prioritized threat actors
- **Industry-specific reports**: Healthcare, manufacturing, technology, financial
- **Supply chain risk analysis**: Cross-industry threat actor correlation
- **Customer assessment reports**: Tailored threat landscapes

## Performance Considerations

### Collection Performance
- **85+ sources processed** in 5-30 minutes per run
- **21,846 victim posts** processed from ransomware.live
- **16,072 additional posts** from RansomWatch GitHub
- **2,902+ threat actors** from MISP Galaxy
- **95%+ success rate** with retry logic and fallback mechanisms

### Database Scaling
- **2,273+ threat actors** with sub-second query performance
- **Batch processing** for large dataset operations
- **Indexing strategy** for group_name, status, victim_count, industry targeting
- **Connection pooling** for concurrent operations

### Memory Management
- **Map-based deduplication** for efficient memory usage
- **Streaming processing** for large source files
- **Garbage collection optimization** for long-running collection processes

## Security and Privacy

### API Key Management
- **Secure storage** in `API-KEYS-SECURE.md` (git ignored)
- **39 configured API keys** with validation and health monitoring
- **Rate limiting** and provider limit compliance
- **Key rotation support** with testing validation

### Data Handling Standards
- **No PII collection** - focus on threat intelligence only
- **Confidence scoring** for reliability-based data weighting
- **Legal compliance** - only public and government sources
- **Test data filtering** - automatic removal of fake/sample data

## Common Development Tasks

### Adding New Intelligence Sources
1. Add structured data URL to `data/discovery/darknet-resources.md`
2. System automatically detects and processes new sources via darknet-resources-parser.js
3. No code changes required for standard JSON/CSV formats
4. Custom parsers available in multi-source-intelligence-collector.js for specialized formats

### Enhancing Customer Analysis
1. Extend customer profile schema in advanced-threat-intelligence-engine.js
2. Add new industry categorization logic
3. Implement additional relationship mapping algorithms
4. Update report generation templates

### Database Schema Evolution
1. Update Supabase schema for new data fields
2. Implement migration logic in supabase-client.js
3. Update confidence scoring algorithms
4. Test with realistic data volumes

## Integration Points

### SIEM Platforms
- **Export capabilities** for Splunk, Elasticsearch, Microsoft Sentinel
- **Detection rule generation** from threat actor TTPs
- **IoC feed integration** with confidence scoring
- **Threat hunting query generation**

### Threat Intelligence Platforms
- **MISP format compliance** for community sharing
- **STIX 2.1 export** for standard TI platform integration
- **OpenCTI compatibility** for graph-based analysis
- **Custom API endpoints** for enterprise integration

## Documentation Files

- `README.md` - Comprehensive platform overview and usage guide
- `CLAUDE.md` - This Claude Code configuration file
- `COMPREHENSIVE-INTELLIGENCE-SYSTEM.md` - System status and operational metrics
- `data/discovery/darknet-resources.md` - 85+ intelligence sources catalog
- `API-KEYS-SECURE.md` - Secure API key storage (git ignored)

## Performance Optimization

### Collection Efficiency
- **Parallel processing** for multiple source endpoints
- **Intelligent retry logic** with exponential backoff
- **Source health monitoring** with automatic failover
- **Batch database operations** to prevent timeouts

### Analysis Performance
- **In-memory caching** for frequently accessed threat actor data
- **Optimized query patterns** for customer-specific analysis
- **Lazy loading** for large dataset operations
- **Result caching** for repeated analysis requests

This configuration provides Claude Code with comprehensive context for working effectively with the Dolon Advanced Threat Intelligence Platform, enabling informed assistance with development, analysis enhancement, customer integration, and strategic threat intelligence operations.