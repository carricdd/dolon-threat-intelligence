# 🌐 DOLON SUPABASE HYBRID ARCHITECTURE

**Status:** 🚀 IMPLEMENTATION READY  
**Strategy:** Cloud-First + Local Cache + Offline AI  
**Benefits:** Always accessible, offline capable, distributed intelligence

---

## 🎯 ARCHITECTURE OVERVIEW

### The Hybrid Approach
```
┌─────────────────────┐    ┌─────────────────────┐    ┌─────────────────────┐
│   SUPABASE CLOUD    │◄──►│   LOCAL CACHE       │◄──►│   LOCAL LLM         │
│                     │    │                     │    │                     │
│ • SQL Database      │    │ • JSON Snapshots    │    │ • Ollama Runtime    │
│ • Vector Store      │    │ • Offline Analysis  │    │ • Threat Analysis   │
│ • Graph Relations   │    │ • Quick Queries     │    │ • Always Available  │
│ • Real-time Sync    │    │ • Mobile Ready      │    │ • Privacy Focused   │
└─────────────────────┘    └─────────────────────┘    └─────────────────────┘
```

### Core Benefits
- **🌍 Global Access**: Data available anywhere with internet
- **📱 Mobile Research**: Full offline capability with local cache
- **🤖 Always-On AI**: Local LLM for threat analysis without connectivity
- **⚡ Performance**: Local cache for instant queries
- **🔐 Privacy**: Sensitive analysis stays local
- **💾 Redundancy**: Multiple data copies ensure availability

---

## 🗄️ SUPABASE DATABASE DESIGN

### Database: `dolon_ti`

#### **SQL Tables** (Structured Intelligence)
```sql
-- Core threat intelligence entities
CREATE TABLE threat_actors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_name VARCHAR(100) UNIQUE NOT NULL,
    aliases TEXT[],
    active_since DATE,
    last_activity TIMESTAMP WITH TIME ZONE,
    target_industries TEXT[],
    target_countries TEXT[],
    confidence_score INTEGER DEFAULT 50,
    ttps JSONB,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE victims (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_name VARCHAR(200) NOT NULL,
    threat_actor_id UUID REFERENCES threat_actors(id),
    industry VARCHAR(100),
    country VARCHAR(100),
    discovered_date TIMESTAMP WITH TIME ZONE,
    data_stolen BOOLEAN DEFAULT FALSE,
    ransom_paid BOOLEAN,
    impact_score INTEGER,
    victim_url VARCHAR(500),
    coordinates POINT, -- For mapping
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE iocs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    value VARCHAR(500) UNIQUE NOT NULL,
    type VARCHAR(50) NOT NULL, -- ip, domain, hash, url, email
    source VARCHAR(100) NOT NULL,
    confidence INTEGER DEFAULT 50,
    threat_actor_id UUID REFERENCES threat_actors(id),
    campaigns TEXT[],
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id VARCHAR(20) UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    cvss_score DECIMAL(3,1),
    exploit_available BOOLEAN DEFAULT FALSE,
    threat_actors UUID[] DEFAULT '{}',
    affected_products TEXT[],
    metadata JSONB,
    published_date DATE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE customer_assets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_name VARCHAR(200) NOT NULL,
    asset_type VARCHAR(100), -- domain, ip_range, technology
    asset_value TEXT NOT NULL,
    industry VARCHAR(100),
    risk_score INTEGER DEFAULT 0,
    threat_matches INTEGER DEFAULT 0,
    last_assessed TIMESTAMP WITH TIME ZONE,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
```

#### **Vector Store** (Semantic Search)
```sql
-- Enable vector extension
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE threat_embeddings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type VARCHAR(50) NOT NULL, -- victim, actor, ioc, vulnerability
    entity_id UUID NOT NULL,
    content_text TEXT NOT NULL,
    embedding VECTOR(1536), -- OpenAI ada-002 dimensions
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX ON threat_embeddings USING ivfflat (embedding vector_cosine_ops);
CREATE INDEX ON threat_embeddings (entity_type);
```

#### **Graph Relations** (Threat Landscape)
```sql
CREATE TABLE threat_relationships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_type VARCHAR(50) NOT NULL,
    source_id UUID NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    target_id UUID NOT NULL,
    relationship_type VARCHAR(100) NOT NULL, -- uses, targets, operates_in, related_to
    confidence INTEGER DEFAULT 50,
    first_observed TIMESTAMP WITH TIME ZONE,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
```

---

## 🔄 HYBRID SYNC ARCHITECTURE

### Cloud-to-Local Sync Flow
```javascript
// src/sync/supabase-sync.js
export class SupabaseSync {
    async syncToLocal() {
        // 1. Pull latest from Supabase
        const cloudData = await this.pullFromCloud();
        
        // 2. Update local cache
        await this.updateLocalCache(cloudData);
        
        // 3. Generate embeddings for new data
        await this.generateLocalEmbeddings();
        
        // 4. Update local LLM knowledge
        await this.updateLocalLLM(cloudData);
    }
    
    async syncToCloud() {
        // 1. Collect local changes
        const localChanges = await this.getLocalChanges();
        
        // 2. Push to Supabase
        await this.pushToCloud(localChanges);
        
        // 3. Update vector store
        await this.updateVectorStore(localChanges);
    }
}
```

### Local Cache Structure
```
data/
├── cache/
│   ├── threat-actors.json      # Latest actor profiles
│   ├── victims.json           # Victim database snapshot
│   ├── iocs.json             # IoC collection
│   ├── vulnerabilities.json  # CVE database
│   └── embeddings.json       # Vector embeddings
├── offline/
│   ├── analysis-patterns.json # LLM analysis templates
│   ├── customer-profiles.json # Customer-specific data
│   └── threat-correlations.json # Relationship mapping
└── llm/
    ├── knowledge-base.json    # Distilled intelligence
    └── analysis-prompts.json  # Threat analysis templates
```

---

## 🤖 LOCAL LLM INTEGRATION

### Recommended Model: **Llama 3.1 8B Instruct**
**Why this model:**
- **Size**: 8B parameters (fits comfortably in 16GB RAM)
- **Intelligence**: Excellent reasoning and analysis capabilities  
- **Speed**: Fast inference on M3 Max
- **Training**: Can be fine-tuned with threat intelligence
- **Ollama Support**: Easy deployment and management

### Installation & Setup
```bash
# Install Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# Pull the model
ollama pull llama3.1:8b-instruct

# Alternative: Specialized security model
ollama pull codellama:13b-instruct  # For code analysis
ollama pull mistral:7b-instruct     # Lighter option
```

### Threat Intelligence Specialization
```javascript
// src/ai/local-llm.js
export class LocalThreatAnalyst {
    constructor() {
        this.ollamaEndpoint = 'http://localhost:11434';
        this.model = 'llama3.1:8b-instruct';
        this.knowledgeBase = new Map();
    }
    
    async analyzeThreats(customerData, threatContext) {
        const prompt = this.buildAnalysisPrompt(customerData, threatContext);
        
        const response = await this.query({
            model: this.model,
            prompt: prompt,
            context: this.getRelevantContext(customerData)
        });
        
        return this.parseAnalysis(response);
    }
    
    buildAnalysisPrompt(customer, threats) {
        return `
You are Dolon, a specialized cybersecurity threat intelligence analyst. 

CUSTOMER PROFILE:
${JSON.stringify(customer, null, 2)}

CURRENT THREAT LANDSCAPE:
${JSON.stringify(threats, null, 2)}

Analyze the customer's risk exposure based on:
1. Industry-specific threat patterns
2. Technology stack vulnerabilities  
3. Geographic threat actors
4. Recent attack campaigns

Provide specific, actionable intelligence in this format:
- CRITICAL RISKS: [List immediate threats]
- THREAT ACTORS: [Relevant groups and their TTPs]
- VULNERABILITIES: [Technical exposures]
- RECOMMENDATIONS: [Specific defensive actions]
        `;
    }
}
```

---

## 🚀 IMPLEMENTATION PLAN

### Phase 1: Supabase Setup
```bash
# Create Supabase project
npx create-supabase-project dolon-ti

# Setup environment
export SUPABASE_URL="https://your-project.supabase.co"
export SUPABASE_ANON_KEY="your-anon-key"
export SUPABASE_SERVICE_KEY="your-service-key"
```

### Phase 2: Migration Script
```javascript
// migrate-to-supabase.js
import { createClient } from '@supabase/supabase-js';

export class SupabaseMigrator {
    async migrateExistingData() {
        // 1. Read current JSON files
        const victims = await fs.readJson('data/victims/victims.json');
        const iocs = await fs.readJson('data/iocs/ioc-database.json');
        
        // 2. Transform and insert to Supabase
        await this.insertVictims(victims);
        await this.insertIOCs(iocs);
        
        // 3. Generate embeddings
        await this.generateEmbeddings();
        
        // 4. Create local cache
        await this.createLocalCache();
    }
}
```

### Phase 3: Offline Capabilities
```javascript
// src/offline/offline-manager.js
export class OfflineManager {
    async enableOfflineMode() {
        // 1. Download full dataset
        await this.downloadFullDataset();
        
        // 2. Initialize local LLM
        await this.initializeLocalLLM();
        
        // 3. Prepare analysis templates
        await this.prepareAnalysisTemplates();
        
        // 4. Enable offline queries
        this.offlineMode = true;
    }
    
    async analyzeOffline(query) {
        if (!this.offlineMode) {
            throw new Error('Offline mode not enabled');
        }
        
        // Use local cache + LLM
        const relevantData = await this.queryLocalCache(query);
        const analysis = await this.localLLM.analyze(relevantData);
        
        return analysis;
    }
}
```

---

## 📊 SUPABASE FEATURES UTILIZATION

### **SQL Database** - Core Intelligence
- Structured threat actor profiles
- Victim tracking with relationships
- IoC management and correlation
- Customer asset inventory

### **Vector Database** - Semantic Search
- Find similar attack patterns
- Threat actor behavior matching
- Customer risk correlation
- Intelligent threat hunting

### **Graph Database** - Relationship Mapping
- Threat actor to victim relationships
- IoC to campaign correlations
- Technology to vulnerability links
- Customer to threat exposure paths

### **Real-time Features** - Live Intelligence
- Instant threat updates across team
- Real-time victim notifications
- Live IoC feed integration
- Collaborative threat analysis

---

## 🔧 LOCAL LLM KNOWLEDGE DISTILLATION

### Claude → Llama Knowledge Transfer
```javascript
// src/ai/knowledge-distillation.js
export class KnowledgeDistillation {
    async distillThreatIntelligence() {
        // 1. Extract Claude's analysis patterns
        const analysisPatterns = await this.extractClaudePatterns();
        
        // 2. Create training examples
        const trainingData = await this.createTrainingExamples();
        
        // 3. Fine-tune local model
        await this.fineTuneLocalModel(trainingData);
        
        // 4. Validate analysis quality
        await this.validateAnalysisQuality();
    }
    
    extractClaudePatterns() {
        return {
            threatActorAnalysis: "Look for TTPs, target industries, geographic focus...",
            victimCorrelation: "Identify patterns in company size, technology stack...",
            riskAssessment: "Evaluate based on threat landscape, vulnerabilities...",
            recommendations: "Prioritize by impact, feasibility, cost..."
        };
    }
}
```

---

## 🛡️ SECURITY & PRIVACY CONSIDERATIONS

### Data Flow Security
- **Cloud**: Encrypted at rest and in transit
- **Local Cache**: AES-256 encryption for sensitive data
- **LLM**: All analysis happens locally (no data leaves machine)
- **Sync**: Authenticated API calls with token rotation

### Privacy Benefits
- **Customer Data**: Can stay local-only if required
- **Sensitive Analysis**: Never leaves your machine
- **Compliance**: Meets data residency requirements
- **Control**: You own all data and processing

---

## 💡 USAGE SCENARIOS

### **Connected Mode** (Full Power)
- Real-time threat intelligence updates
- Collaborative team analysis
- Global threat correlation
- Customer-specific risk scoring

### **Offline Mode** (Mobile Research)
- Complete threat database access via cache
- Local LLM-powered analysis
- Customer risk assessment
- Incident response planning

### **Hybrid Mode** (Best of Both)
- Sync when connected
- Analyze offline
- Queue updates for next sync
- Never lose productivity

---

**This hybrid architecture gives you the best of all worlds: cloud accessibility, offline capability, and private AI analysis - perfect for mobile threat intelligence research!**