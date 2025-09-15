# 🔍 Dolon Research System

## Comprehensive Threat Intelligence Source Discovery

The Dolon Research System is an advanced, automated platform for continuously discovering new threat intelligence sources across the internet. It combines multiple discovery agents to find APIs, databases, tools, and research papers that can enhance your threat intelligence capabilities.

## 🚀 Key Features

### 📡 **Multi-Agent Discovery System**
- **GitHub Mining Agent**: Discovers threat intelligence repositories, tools, and data files
- **Web Crawler**: Extracts source links from existing threat intelligence resources  
- **News Monitor**: Tracks cybersecurity news for mentions of new platforms and breaches
- **API Tester**: Automatically validates discovered APIs for functionality and data quality

### 🎯 **Intelligent Quality Assessment**
- **Domain Reputation Scoring**: Evaluates source credibility based on domain authority
- **Content Quality Analysis**: Assesses threat intelligence relevance and data quality
- **Risk Factor Detection**: Identifies potential security and reliability concerns
- **Confidence Scoring**: Provides numeric confidence ratings for each discovered source

### 📊 **Automated Reporting & Integration**
- **Structured Discovery Reports**: Detailed analysis of found sources with recommendations
- **Integration Readiness**: Identifies sources ready for immediate platform integration  
- **Export Formats**: JSON, CSV, and HTML reports for various use cases
- **Real-time Monitoring**: Continuous discovery with configurable intervals

## 🏗️ System Architecture

```
src/research/
├── source-discovery-agent.js     # Main orchestrator
├── github-miner.js               # GitHub repository discovery  
├── web-crawler.js                # Web scraping for source links
├── api-tester.js                 # Automated API testing
├── source-quality-rater.js       # Quality assessment engine
├── news-monitor.js               # Security news monitoring
├── config.js                     # Configuration management
├── cli.js                        # Command-line interface
└── index.js                      # System entry point
```

## 🛠️ Installation & Setup

### Prerequisites
- Node.js 18+ 
- GitHub API token (for repository discovery)
- Adequate disk space for discovery data

### Environment Variables
```bash
# Required for GitHub mining
export GITHUB_TOKEN="your_github_token_here"

# Optional integrations  
export DOLON_WEBHOOK_URL="your_webhook_url"
export SLACK_WEBHOOK_URL="your_slack_webhook"
```

### Quick Start
```bash
# Install dependencies (already done if you have Dolon)
npm install

# Run one-time discovery
npm run research:discover

# Start continuous discovery system
npm run research:start

# Check system status
npm run research:status
```

## 📋 Command Reference

### Discovery Commands
```bash
# Run continuous discovery (recommended)
npm run research:start

# One-time discovery run
npm run research:discover

# Discovery with specific agents only
npm run research:discover -- --agent github
npm run research:discover -- --disable-newsmonitor
```

### Reporting Commands
```bash
# Generate system report
npm run research:report

# Generate sources report with quality filter
npm run research:report -- --type sources --min-quality 0.7

# Integration opportunities report  
npm run research:report -- --type integration
```

### Source Management
```bash
# List all discovered sources
npm run research:list

# Filter by category and quality
npm run research:list -- --category api --min-quality 0.8

# Export to CSV
npm run research:list -- --format csv --output sources.csv
```

### Integration
```bash
# Show integration opportunities (dry run)
npm run research:integrate -- --dry-run

# Integrate high-quality sources
npm run research:integrate -- --min-quality 0.8
```

## ⚙️ Configuration

### Basic Configuration
```javascript
{
  system: {
    discoveryInterval: 24 * 60 * 60 * 1000, // 24 hours
    minConfidenceScore: 0.6,
    outputPath: 'data/discovery'
  },
  github: {
    enabled: true,
    searchLimit: 100,
    rateLimit: 5000 // ms between requests
  },
  webCrawler: {
    enabled: true,
    maxDepth: 2,
    respectRobotsTxt: true
  }
}
```

### Advanced Options
```bash
# Custom discovery interval (6 hours)  
npm run research:start -- --interval 6

# Custom output directory
npm run research:start -- --output /path/to/output

# Disable specific agents
npm run research:start -- --disable-github --disable-webcrawler
```

## 📈 Quality Assessment

### Scoring Criteria
- **Domain Reputation (30%)**: Government, educational, established security organizations
- **Content Quality (25%)**: Threat intel keywords, structured data, documentation
- **Context Assessment (25%)**: Discovery method, community validation, references  
- **Category Classification (20%)**: API, database, tool, analysis, news

### Quality Score Ranges
- **0.8-1.0**: Excellent - Ready for immediate integration
- **0.6-0.8**: Good - Recommended for manual review
- **0.4-0.6**: Fair - Requires investigation and validation
- **0.0-0.4**: Poor - Not recommended for integration

### Risk Factors
- No HTTPS encryption
- Suspicious domain TLDs
- Unknown organizations
- Missing contact information
- Broken links or outdated content

## 🔗 Discovery Agents

### GitHub Mining Agent
- **Search Patterns**: 25+ threat intelligence keywords
- **Repository Analysis**: Stars, forks, recent activity, file patterns
- **Code Search**: Looks for IoC files, threat data, API documentation
- **Rate Limiting**: Respects GitHub API limits with exponential backoff

### Web Crawler  
- **Seed URLs**: 20+ established threat intelligence sites
- **Link Discovery**: Finds "Related Links", "Resources", "Tools" sections
- **Robots.txt Compliance**: Respects site crawling policies
- **Domain Limits**: Prevents overwhelming any single domain

### News Monitor
- **RSS Feeds**: 15+ major cybersecurity news sources
- **Research Papers**: arXiv cryptography and security submissions  
- **Keyword Filtering**: Identifies new platform and tool announcements
- **Academic Sources**: University and research institution publications

### API Tester
- **Connectivity Testing**: Response times, status codes, SSL validation
- **Endpoint Discovery**: Tests common API paths and parameters
- **Data Quality Assessment**: Analyzes response formats and threat intel content
- **Authentication Detection**: Identifies required credentials and access methods

## 📊 Output Formats

### JSON Report Structure
```json
{
  "generatedAt": "2024-01-15T10:30:00Z",
  "statistics": {
    "totalSources": 1247,
    "byCategory": { "api": 423, "database": 298, "tool": 201 },
    "highQuality": 89,
    "readyForIntegration": 23
  },
  "recommendations": [
    {
      "type": "integration", 
      "priority": "high",
      "message": "23 high-quality sources ready for integration"
    }
  ],
  "sources": [...]
}
```

### CSV Export Fields
- url, name, category, qualityScore, discoveryAgent
- description, discoveredAt, qualityReasons, riskFactors

### HTML Dashboard
- Visual statistics and charts
- Integration opportunity summary  
- Source quality distribution
- Recent discovery timeline

## 🔧 Integration with Dolon Platform

### Automatic Integration
```javascript
// Configure in config.js
integration: {
  dolon: {
    enabled: true,
    autoImportSources: false, // Manual review recommended
    minimumQualityScore: 0.7,
    categoriesSupported: ['api', 'database', 'tool']
  }
}
```

### Manual Integration Process
1. **Discovery**: System finds and rates new sources
2. **Quality Assessment**: Automated scoring and risk analysis  
3. **Review**: Manual validation of high-scoring sources
4. **Integration**: Add approved sources to Dolon IoC collection
5. **Monitoring**: Track source performance and data quality

## 🚨 Monitoring & Alerts

### System Health
- Discovery agent status and errors
- Source discovery rate trends
- Quality score distributions
- Integration success rates

### Notifications
- High-quality source discoveries  
- Integration opportunities
- System errors and failures
- Discovery milestone achievements

## 🔒 Security Considerations

### Rate Limiting
- GitHub API: 5000ms between requests
- Web crawler: 1000ms between requests  
- News feeds: Respects publisher limits
- API testing: Conservative request patterns

### Domain Security
- HTTPS preference and validation
- Blocked domain list for known threats
- SSL certificate verification
- Suspicious TLD detection

### Data Protection
- No storage of sensitive information
- API keys secured in environment variables
- Local data storage with optional encryption
- Audit logging for all activities

## 📚 Example Use Cases

### 1. Daily Threat Intel Harvesting
```bash
# Set up daily automated discovery
npm run research:start -- --interval 24

# Generate weekly integration report
npm run research:report -- --type integration --output weekly-report.json
```

### 2. API-Focused Discovery
```bash
# Discover only API sources
npm run research:discover -- --agent github
npm run research:list -- --category api --min-quality 0.7
```

### 3. News-Driven Research
```bash
# Monitor security news for new tools
npm run research:discover -- --agent newsmonitor
npm run research:report -- --type sources --format html
```

### 4. Quality Assessment Pipeline
```bash
# Continuous quality assessment
npm run research:start -- --min-confidence 0.8
npm run research:integrate -- --dry-run --min-quality 0.8
```

## 🤝 Contributing

### Development Setup
```bash
git clone <repository>
cd src/research
npm install
```

### Adding New Discovery Agents
1. Implement agent interface in new file
2. Add configuration options to config.js
3. Register with SourceDiscoveryAgent
4. Add CLI options and documentation

### Quality Rating Enhancements  
1. Update domain reputation database
2. Add new quality indicators
3. Enhance risk factor detection
4. Improve category classification

## 📄 License & Credits

This research system is part of the Dolon Threat Intelligence Platform, released under MIT License.

### Acknowledgments
- Abuse.ch for threat intelligence leadership
- GitHub for open source threat intel repositories
- Security news outlets for discovery opportunities
- Academic researchers for threat intelligence advancement

---

## 🆘 Support & Troubleshooting

### Common Issues

**GitHub Rate Limiting**
- Ensure GITHUB_TOKEN is set
- Reduce search frequency in config
- Check token permissions

**Web Crawler Blocked**  
- Sites may block automated requests
- Adjust User-Agent string
- Respect robots.txt settings

**News Feed Timeouts**
- Some RSS feeds may be slow
- Increase request timeout values
- Skip problematic feeds temporarily

**Low Quality Scores**
- Many sources fail quality thresholds
- Adjust minConfidenceScore in config
- Review quality assessment criteria

### Getting Help
- Check logs in data/discovery/logs/
- Review configuration validation errors
- Run with --verbose for detailed output
- Submit issues with log excerpts

### Performance Optimization
- Reduce concurrent discoveries
- Increase rate limiting delays  
- Filter by specific source categories
- Use local caching for repeated runs

The Dolon Research System transforms threat intelligence discovery from a manual, time-intensive process into an automated, scalable operation that continuously finds and evaluates new sources to keep your threat intelligence platform current and comprehensive.