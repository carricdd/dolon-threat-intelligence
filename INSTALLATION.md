# Dolon Advanced Threat Intelligence Platform - Installation Guide

## 📋 Prerequisites

### System Requirements
- **Node.js**: Version 18.0 or higher
- **npm**: Version 8.0 or higher (comes with Node.js)
- **Git**: For cloning the repository
- **Supabase Account**: For database hosting (free tier available)

### Hardware Requirements
- **RAM**: Minimum 4GB, recommended 8GB+
- **Storage**: 5GB free space for application and data
- **Network**: Stable internet connection for API access

## 🚀 Quick Installation

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/dolon-threat-intelligence.git
cd dolon-threat-intelligence
```

### 2. Install Dependencies
```bash
npm install
```

### 3. Database Setup (Supabase)

#### Create Supabase Project
1. Go to [supabase.com](https://supabase.com)
2. Sign up/login and create a new project
3. Choose a database password and region
4. Wait for project to be ready (~2 minutes)

#### Get Database Credentials
1. Go to Project Settings → API
2. Copy the following values:
   - **Project URL**: `https://your-project-id.supabase.co`
   - **Service Role Key**: `service_role` key (not `anon` key)

### 4. Configure Environment Variables
```bash
# Copy environment template
cp .env.example .env.local

# Edit with your actual values
nano .env.local
```

**Required Configuration**:
```bash
# Supabase Database Configuration
DOLON_SUPABASE_URL=https://your-project-id.supabase.co
DOLON_SUPABASE_SERVICE_KEY=your_service_role_key_here

# Basic Application Settings
NODE_ENV=development
LOG_LEVEL=info
```

### 5. Initialize Database Schema
The database schema will be automatically created when you first run the collection scripts.

### 6. Test Installation
```bash
# Test database connection
npm run database-status

# Test basic functionality
npm run quick-ransomware
```

## 🔑 API Keys Configuration (Optional but Recommended)

For enhanced data collection, configure API keys in a secure file:

### 1. Create API Keys File
```bash
# Create secure API keys file (automatically ignored by git)
touch API-KEYS-SECURE.md
```

### 2. Add API Keys to File
Edit `API-KEYS-SECURE.md` and add your keys in this format:
```markdown
# Dolon API Keys Configuration

## VirusTotal
VT_API_KEY=your_virustotal_api_key_here

## Shodan
SHODAN_API_KEY=your_shodan_api_key_here

## AlienVault OTX
OTX_API_KEY=your_otx_api_key_here

## Hybrid Analysis
HYBRID_ANALYSIS_API_KEY=your_hybrid_analysis_key_here

## AbuseIPDB
ABUSEIPDB_API_KEY=your_abuseipdb_key_here

## GreyNoise
GREYNOISE_API_KEY=your_greynoise_key_here
```

### 3. Validate API Keys
```bash
npm run test-api-keys
```

## 🗄️ Database Schema Details

The system automatically creates these tables in Supabase:

### Core Tables
- **threat_actors**: Main threat group profiles and metadata
- **victims**: Individual victim records with industry/geographic data
- **iocs**: Indicators of compromise with attribution
- **incidents**: Breach and attack data correlation
- **companies**: Organization profiles for victim analysis

### Schema Creation
Database tables are created automatically on first run. If you need to manually reset:

1. Go to Supabase Dashboard → SQL Editor
2. Run: `DROP TABLE IF EXISTS threat_actors, victims, iocs, incidents, companies CASCADE;`
3. Restart collection: `npm run comprehensive-intel`

## 🚀 First Data Collection

### Quick Start (5 minutes)
```bash
# Fast collection from primary source (288+ groups)
npm run quick-ransomware
```

### Comprehensive Collection (15-30 minutes)
```bash
# Full collection from 85+ sources (2,273+ groups)
npm run comprehensive-intel
```

### Advanced Analytics
```bash
# Generate strategic threat intelligence
npm run advanced-threat-intel

# Perform victim-focused analysis
npm run victim-analysis

# Database analysis and statistics
npm run analyze-actors
```

## 📊 Verify Installation Success

### 1. Check Database Population
```bash
npm run database-status
```

Expected output:
```
✅ Database Status: Connected
✅ Threat Actors: 2,000+ groups
✅ Victim Data: 100+ groups with victims
✅ Geographic Coverage: 50+ countries
✅ Industry Coverage: 15+ sectors
```

### 2. Test Advanced Features
```bash
# Test multi-source collection
npm run multi-source-intel

# Test analytics engine
npm run advanced-threat-intel
```

### 3. Verify Report Generation
Check for generated reports in:
- `output/intelligence-reports/`
- `output/advanced-threat-reports/`

## 🔧 Automated Operations Setup

### Weekly Collection Scheduler
```bash
# Start automated weekly collection (Mondays 2:00 AM UTC)
npm run intel-scheduler
```

### Background Process (Linux/Mac)
```bash
# Run as background service
nohup npm run intel-scheduler > scheduler.log 2>&1 &
```

### Docker Deployment (Optional)
```bash
# Build and run with Docker
docker build -t dolon-intel .
docker run -d --name dolon --env-file .env.local dolon-intel
```

## 🛠️ Troubleshooting

### Common Issues

#### "Database connection failed"
- Verify Supabase URL and service key in `.env.local`
- Check Supabase project status in dashboard
- Ensure service key (not anon key) is used

#### "API key validation failed"
- Check `API-KEYS-SECURE.md` format
- Verify API keys are active and have proper permissions
- Run `npm run test-api-keys` for detailed validation

#### "Collection timeouts"
- Normal for some darknet sources
- Check internet connectivity
- Some sources may be temporarily unavailable

#### "No data collected"
- Verify database connection first
- Check logs in `output/scheduler-logs/`
- Some sources may require specific API keys

### Debug Mode
```bash
# Enable verbose logging
DEBUG_MODE=true npm run comprehensive-intel
```

### Log Files
- Application logs: Console output
- Scheduler logs: `output/scheduler-logs/scheduler.log`
- Error reports: `output/scheduler-logs/error-report-*.json`

## 📈 Performance Optimization

### For Large Datasets
```bash
# Use batch processing for large collections
npm run batch-multi-source
```

### Memory Management
- Default batch size: 50 records
- Increase for more RAM: Set `COLLECTION_BATCH_SIZE=100` in `.env.local`
- Monitor memory usage during collection

### API Rate Limiting
- Default: 60 requests per minute
- Adjust: Set `API_RATE_LIMIT=30` in `.env.local` for stricter limits
- Commercial API keys typically have higher limits

## 🔐 Security Best Practices

### API Key Security
- **Never commit API keys** to git (automatically excluded)
- Store keys in `API-KEYS-SECURE.md` only
- Rotate keys periodically
- Use environment variables for production

### Database Security
- Use Supabase service key (full access required for operations)
- Enable Row Level Security (RLS) for production
- Regular database backups recommended

### Network Security
- Consider VPN for sensitive collections
- Monitor API usage for unusual activity
- Implement IP whitelisting where possible

## 🌐 Production Deployment

### Environment Configuration
```bash
# Production environment variables
NODE_ENV=production
LOG_LEVEL=warn
FILTER_TEST_DATA=true
VALIDATE_API_KEYS=true
MONITOR_SOURCE_HEALTH=true
```

### Process Management
```bash
# Using PM2 for production
npm install -g pm2
pm2 start npm --name "dolon-scheduler" -- run intel-scheduler
pm2 save
pm2 startup
```

### Monitoring Setup
- Monitor disk space in `output/` directories
- Set up log rotation for scheduler logs
- Monitor Supabase usage and scaling
- Track API quota consumption

## 📞 Support and Next Steps

### Getting Help
- Check logs in `output/scheduler-logs/`
- Review troubleshooting section above
- Verify all prerequisites are met

### Advanced Configuration
- See `.env.example` for all available options
- Review `COMPREHENSIVE-INTELLIGENCE-SYSTEM.md` for detailed system documentation
- Check `PROJECT-OVERVIEW.md` for strategic context

### Development Setup
```bash
# Development mode with auto-restart
npm run dev

# Run tests
npm test

# Code linting
npm run lint
```

---

## ✅ Installation Checklist

- [ ] Node.js 18+ installed
- [ ] Repository cloned
- [ ] Dependencies installed (`npm install`)
- [ ] Supabase project created
- [ ] Environment variables configured (`.env.local`)
- [ ] Database connection tested (`npm run database-status`)
- [ ] First collection completed (`npm run quick-ransomware`)
- [ ] API keys configured (optional, `API-KEYS-SECURE.md`)
- [ ] API keys validated (`npm run test-api-keys`)
- [ ] Comprehensive collection tested (`npm run comprehensive-intel`)
- [ ] Reports generated and verified in `output/`
- [ ] Scheduler setup (optional, `npm run intel-scheduler`)

**Congratulations!** Your Dolon Advanced Threat Intelligence Platform is now operational and ready to deliver comprehensive, relationship-driven threat intelligence.