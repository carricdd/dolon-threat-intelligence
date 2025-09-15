-- =====================================================
-- DOLON THREAT INTELLIGENCE DATABASE SCHEMA
-- =====================================================
-- 
-- INSTRUCTIONS:
-- 1. Create a new Supabase project: "dolon"
-- 2. Copy this entire SQL script
-- 3. Paste it into your Supabase SQL Editor
-- 4. Run it to create the complete schema
-- 
-- This creates a comprehensive threat intelligence database with:
-- ✓ SQL tables for structured threat intelligence
-- ✓ Graph relationships for threat actor evolution tracking
-- ✓ Vector embeddings for behavioral pattern matching
-- ✓ All indexes and functions for optimal performance
-- 
-- =====================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Migration tracking table
CREATE TABLE _migrations (
  id SERIAL PRIMARY KEY,
  migration_name VARCHAR(100) UNIQUE NOT NULL,
  executed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  success BOOLEAN DEFAULT TRUE
);

-- =====================================================
-- THREAT ACTORS & EVOLUTION TRACKING
-- =====================================================

CREATE TABLE threat_actors (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_name VARCHAR(200) UNIQUE NOT NULL,
  aliases TEXT[] DEFAULT '{}'::TEXT[],
  status VARCHAR(50) DEFAULT 'active', -- active, dormant, disbanded, evolved
  first_observed DATE,
  last_activity TIMESTAMP WITH TIME ZONE,
  
  -- Attribution & Behavior
  confidence_score INTEGER DEFAULT 50 CHECK (confidence_score >= 0 AND confidence_score <= 100),
  sophistication_level VARCHAR(20), -- novice, intermediate, advanced, elite
  primary_motivation VARCHAR(50), -- financial, espionage, disruption, ideology
  
  -- Targeting Patterns (creatures of habit!)
  target_industries TEXT[] DEFAULT '{}'::TEXT[],
  target_countries TEXT[] DEFAULT '{}'::TEXT[],
  target_company_sizes TEXT[] DEFAULT '{}'::TEXT[], -- startup, sme, enterprise, government
  
  -- Technical Patterns
  preferred_attack_vectors TEXT[] DEFAULT '{}'::TEXT[],
  signature_ttps JSONB DEFAULT '{}',
  infrastructure_patterns JSONB DEFAULT '{}',
  
  -- Evolution Tracking (The Attribution Magic!)
  parent_group_id UUID REFERENCES threat_actors(id),
  successor_group_ids UUID[] DEFAULT '{}'::UUID[],
  evolution_type VARCHAR(50), -- split, merger, rebrand, absorption
  evolution_date DATE,
  evolution_reason TEXT,
  
  -- Metadata
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- CAMPAIGNS & OPERATIONS
-- =====================================================

CREATE TABLE campaigns (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  campaign_name VARCHAR(200),
  campaign_code VARCHAR(50),
  threat_actor_id UUID REFERENCES threat_actors(id),
  
  -- Timeline
  start_date DATE,
  end_date DATE,
  status VARCHAR(50) DEFAULT 'active',
  
  -- Campaign Characteristics
  campaign_type VARCHAR(50), -- ransomware, espionage, supply_chain
  target_scope VARCHAR(50), -- targeted, opportunistic, mass
  victim_count INTEGER DEFAULT 0,
  
  -- Attribution Evidence
  attribution_confidence INTEGER DEFAULT 50 CHECK (attribution_confidence >= 0 AND attribution_confidence <= 100),
  attribution_evidence JSONB DEFAULT '{}',
  
  -- Campaign Intelligence
  objectives TEXT[] DEFAULT '{}'::TEXT[],
  ttps_used JSONB DEFAULT '{}',
  infrastructure JSONB DEFAULT '{}',
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- VICTIMS & BREACH INTELLIGENCE
-- =====================================================

CREATE TABLE victims (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_name VARCHAR(300) NOT NULL,
  domain VARCHAR(200),
  
  -- Attribution
  threat_actor_id UUID REFERENCES threat_actors(id),
  campaign_id UUID REFERENCES campaigns(id),
  attribution_confidence INTEGER DEFAULT 50 CHECK (attribution_confidence >= 0 AND attribution_confidence <= 100),
  
  -- Organization Profile
  industry VARCHAR(100),
  sub_industry VARCHAR(100),
  company_size VARCHAR(50),
  revenue_range VARCHAR(50),
  employee_count_range VARCHAR(50),
  
  -- Geographic
  country VARCHAR(100),
  region VARCHAR(100),
  city VARCHAR(100),
  coordinates POINT, -- For mapping
  
  -- Breach Timeline
  discovered_date TIMESTAMP WITH TIME ZONE,
  breach_date TIMESTAMP WITH TIME ZONE, -- Actual compromise
  disclosure_date TIMESTAMP WITH TIME ZONE, -- Public disclosure
  
  -- Impact Assessment
  data_types_stolen TEXT[] DEFAULT '{}'::TEXT[], -- pii, financial, healthcare, ip
  estimated_records INTEGER,
  ransom_demanded BOOLEAN DEFAULT FALSE,
  ransom_amount VARCHAR(100),
  ransom_paid BOOLEAN,
  business_impact VARCHAR(50), -- minimal, moderate, severe, critical
  
  -- Technical Details
  attack_vectors TEXT[] DEFAULT '{}'::TEXT[],
  compromised_systems TEXT[] DEFAULT '{}'::TEXT[],
  dwell_time_days INTEGER, -- How long attackers were inside
  
  -- Recovery
  recovery_time_days INTEGER,
  recovery_cost_estimate VARCHAR(100),
  
  -- Sources & Verification
  source VARCHAR(100) NOT NULL,
  source_confidence INTEGER DEFAULT 50 CHECK (source_confidence >= 0 AND source_confidence <= 100),
  verification_status VARCHAR(50) DEFAULT 'unverified',
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- IOCS & TECHNICAL INDICATORS
-- =====================================================

CREATE TABLE iocs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  value VARCHAR(1000) UNIQUE NOT NULL,
  type VARCHAR(50) NOT NULL, -- ip, domain, hash, url, email, filename
  
  -- Attribution
  threat_actor_id UUID REFERENCES threat_actors(id),
  campaign_id UUID REFERENCES campaigns(id),
  
  -- Intelligence
  confidence INTEGER DEFAULT 50 CHECK (confidence >= 0 AND confidence <= 100),
  threat_level VARCHAR(20) DEFAULT 'medium',
  status VARCHAR(20) DEFAULT 'active',
  
  -- Context
  source VARCHAR(100) NOT NULL,
  first_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  last_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  tags TEXT[] DEFAULT '{}'::TEXT[],
  
  -- Technical Details
  malware_family VARCHAR(100),
  infrastructure_type VARCHAR(50), -- c2, payload, staging, exfil
  kill_chain_phase VARCHAR(50), -- reconnaissance, delivery, exploitation
  
  -- Relationships
  related_campaigns TEXT[] DEFAULT '{}'::TEXT[],
  related_malware TEXT[] DEFAULT '{}'::TEXT[],
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- TTPs & BEHAVIORAL PATTERNS
-- =====================================================

CREATE TABLE ttps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  
  -- MITRE ATT&CK Mapping
  mitre_technique_id VARCHAR(20), -- T1566.001
  mitre_tactic VARCHAR(50), -- Initial Access
  mitre_technique VARCHAR(100), -- Spearphishing Attachment
  mitre_subtechnique VARCHAR(100),
  
  -- Threat Actor Association
  threat_actor_id UUID REFERENCES threat_actors(id),
  campaign_id UUID REFERENCES campaigns(id),
  
  -- Behavioral Details
  description TEXT,
  implementation_details JSONB DEFAULT '{}',
  tools_used TEXT[] DEFAULT '{}'::TEXT[],
  
  -- Pattern Analysis (Attribution Goldmine!)
  frequency_score INTEGER DEFAULT 0, -- How often this actor uses this TTP
  effectiveness_score INTEGER DEFAULT 0, -- How successful it is for them
  signature_level INTEGER DEFAULT 0 CHECK (signature_level >= 0 AND signature_level <= 100), -- How unique to this actor
  
  -- Evidence
  observed_instances INTEGER DEFAULT 1,
  first_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  last_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- CUSTOMER PROFILES & RISK ASSESSMENT
-- =====================================================

CREATE TABLE customer_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_name VARCHAR(200) UNIQUE NOT NULL,
  
  -- Organization Details
  industry VARCHAR(100),
  sub_industry VARCHAR(100),
  company_size VARCHAR(50),
  countries_of_operation TEXT[] DEFAULT '{}'::TEXT[],
  
  -- Risk Assessment
  overall_risk_score INTEGER DEFAULT 0 CHECK (overall_risk_score >= 0 AND overall_risk_score <= 100),
  industry_risk_level VARCHAR(20),
  threat_exposure_score INTEGER DEFAULT 0 CHECK (threat_exposure_score >= 0 AND threat_exposure_score <= 100),
  
  -- Threat Profile
  relevant_threat_actors UUID[] DEFAULT '{}'::UUID[],
  targeted_by_groups TEXT[] DEFAULT '{}'::TEXT[],
  industry_attack_frequency INTEGER DEFAULT 0,
  
  -- Assessment History
  last_assessed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  assessment_version INTEGER DEFAULT 1,
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE customer_assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id UUID REFERENCES customer_profiles(id) ON DELETE CASCADE,
  
  -- Asset Details
  asset_type VARCHAR(100), -- domain, ip_range, technology, vendor
  asset_value TEXT NOT NULL,
  asset_description TEXT,
  
  -- Risk Analysis
  threat_matches INTEGER DEFAULT 0,
  vulnerability_score INTEGER DEFAULT 0 CHECK (vulnerability_score >= 0 AND vulnerability_score <= 100),
  exposure_level VARCHAR(20) DEFAULT 'unknown',
  
  -- Threat Correlation
  matching_iocs UUID[] DEFAULT '{}'::UUID[],
  targeting_groups UUID[] DEFAULT '{}'::UUID[],
  relevant_campaigns UUID[] DEFAULT '{}'::UUID[],
  
  -- Monitoring
  last_checked TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  alert_threshold INTEGER DEFAULT 50 CHECK (alert_threshold >= 0 AND alert_threshold <= 100),
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- GRAPH RELATIONSHIPS (Attribution Magic!)
-- =====================================================

CREATE TABLE entity_relationships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  
  -- Source Entity
  source_type VARCHAR(50) NOT NULL, -- threat_actor, campaign, victim, ioc, ttp
  source_id UUID NOT NULL,
  source_name VARCHAR(200), -- Denormalized for performance
  
  -- Target Entity
  target_type VARCHAR(50) NOT NULL,
  target_id UUID NOT NULL,
  target_name VARCHAR(200), -- Denormalized for performance
  
  -- Relationship Details
  relationship_type VARCHAR(100) NOT NULL, -- evolved_from, split_into, uses_ioc, targets_industry, etc.
  relationship_strength INTEGER DEFAULT 50 CHECK (relationship_strength >= 0 AND relationship_strength <= 100),
  relationship_status VARCHAR(20) DEFAULT 'active',
  
  -- Evidence & Attribution
  evidence_sources TEXT[] DEFAULT '{}'::TEXT[],
  evidence_strength INTEGER DEFAULT 50 CHECK (evidence_strength >= 0 AND evidence_strength <= 100),
  analyst_notes TEXT,
  
  -- Timeline
  first_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  last_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  relationship_duration_days INTEGER,
  
  -- Behavioral Patterns (Key for "creatures of habit" attribution!)
  behavioral_similarity_score INTEGER DEFAULT 0 CHECK (behavioral_similarity_score >= 0 AND behavioral_similarity_score <= 100),
  ttp_overlap_count INTEGER DEFAULT 0,
  infrastructure_overlap BOOLEAN DEFAULT FALSE,
  timing_correlation BOOLEAN DEFAULT FALSE,
  
  metadata JSONB DEFAULT '{}',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  
  -- Prevent duplicate relationships
  UNIQUE(source_type, source_id, target_type, target_id, relationship_type)
);

-- =====================================================
-- VECTOR EMBEDDINGS (Semantic Search & Pattern Matching)
-- =====================================================

CREATE TABLE threat_embeddings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  
  -- Entity Reference
  entity_type VARCHAR(50) NOT NULL, -- threat_actor, campaign, victim, ttp
  entity_id UUID NOT NULL,
  content_type VARCHAR(50) NOT NULL, -- description, behavior, infrastructure
  
  -- Content & Embedding
  content_text TEXT NOT NULL,
  content_hash VARCHAR(64), -- For deduplication
  embedding VECTOR(1536), -- OpenAI ada-002 or similar dimensions
  
  -- Semantic Analysis
  keywords TEXT[] DEFAULT '{}'::TEXT[],
  topics TEXT[] DEFAULT '{}'::TEXT[],
  sentiment_score DECIMAL(3,2), -- For analyzing threat communications
  
  -- Performance
  embedding_model VARCHAR(50) DEFAULT 'text-embedding-ada-002',
  embedding_version INTEGER DEFAULT 1,
  
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- BEHAVIORAL EMBEDDINGS (Attribution Goldmine!)
-- =====================================================

CREATE TABLE behavioral_embeddings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  
  -- Pattern Source
  threat_actor_id UUID REFERENCES threat_actors(id),
  pattern_type VARCHAR(50) NOT NULL, -- attack_sequence, infrastructure, communication
  
  -- Behavioral Fingerprint
  behavior_description TEXT NOT NULL,
  behavior_embedding VECTOR(1536),
  
  -- Pattern Characteristics
  pattern_uniqueness_score INTEGER DEFAULT 50 CHECK (pattern_uniqueness_score >= 0 AND pattern_uniqueness_score <= 100),
  pattern_stability_score INTEGER DEFAULT 50 CHECK (pattern_stability_score >= 0 AND pattern_stability_score <= 100),
  attribution_weight INTEGER DEFAULT 50 CHECK (attribution_weight >= 0 AND attribution_weight <= 100),
  
  -- Evidence
  observed_campaigns TEXT[] DEFAULT '{}'::TEXT[],
  supporting_evidence JSONB DEFAULT '{}',
  
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =====================================================
-- PERFORMANCE INDEXES
-- =====================================================

-- Core entity indexes
CREATE INDEX idx_threat_actors_status ON threat_actors(status);
CREATE INDEX idx_threat_actors_last_activity ON threat_actors(last_activity DESC);
CREATE INDEX idx_threat_actors_industries ON threat_actors USING GIN(target_industries);
CREATE INDEX idx_threat_actors_countries ON threat_actors USING GIN(target_countries);

CREATE INDEX idx_victims_industry ON victims(industry);
CREATE INDEX idx_victims_country ON victims(country);
CREATE INDEX idx_victims_discovered ON victims(discovered_date DESC);
CREATE INDEX idx_victims_threat_actor ON victims(threat_actor_id);
CREATE INDEX idx_victims_campaign ON victims(campaign_id);

CREATE INDEX idx_iocs_type ON iocs(type);
CREATE INDEX idx_iocs_threat_level ON iocs(threat_level);
CREATE INDEX idx_iocs_status ON iocs(status);
CREATE INDEX idx_iocs_threat_actor ON iocs(threat_actor_id);
CREATE INDEX idx_iocs_last_seen ON iocs(last_seen DESC);

CREATE INDEX idx_campaigns_threat_actor ON campaigns(threat_actor_id);
CREATE INDEX idx_campaigns_dates ON campaigns(start_date, end_date);
CREATE INDEX idx_campaigns_status ON campaigns(status);

-- Graph relationship indexes for traversal performance
CREATE INDEX idx_relationships_source ON entity_relationships(source_type, source_id);
CREATE INDEX idx_relationships_target ON entity_relationships(target_type, target_id);
CREATE INDEX idx_relationships_type ON entity_relationships(relationship_type);
CREATE INDEX idx_relationships_strength ON entity_relationships(relationship_strength DESC);
CREATE INDEX idx_relationships_behavioral ON entity_relationships(behavioral_similarity_score DESC);

-- Vector similarity indexes
CREATE INDEX idx_threat_embeddings_vector ON threat_embeddings USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);
CREATE INDEX idx_threat_embeddings_entity ON threat_embeddings(entity_type, entity_id);

CREATE INDEX idx_behavioral_embeddings_vector ON behavioral_embeddings USING ivfflat (behavior_embedding vector_cosine_ops) WITH (lists = 100);
CREATE INDEX idx_behavioral_embeddings_actor ON behavioral_embeddings(threat_actor_id);

-- Full text search indexes
CREATE INDEX idx_victims_name_search ON victims USING GIN(to_tsvector('english', company_name));
CREATE INDEX idx_threat_actors_name_search ON threat_actors USING GIN(to_tsvector('english', group_name));
CREATE INDEX idx_iocs_value_search ON iocs USING GIN(to_tsvector('english', value));

-- Composite indexes for common queries
CREATE INDEX idx_victims_industry_date ON victims(industry, discovered_date DESC);
CREATE INDEX idx_iocs_type_confidence ON iocs(type, confidence DESC);
CREATE INDEX idx_relationships_source_strength ON entity_relationships(source_type, source_id, relationship_strength DESC);

-- =====================================================
-- UTILITY FUNCTIONS
-- =====================================================

-- Function to find threat actor evolution paths
CREATE OR REPLACE FUNCTION get_threat_actor_lineage(actor_id UUID)
RETURNS TABLE(
  id UUID,
  group_name VARCHAR(200),
  evolution_type VARCHAR(50),
  evolution_date DATE,
  depth INTEGER,
  path UUID[]
) AS $$
WITH RECURSIVE actor_evolution AS (
  -- Base case
  SELECT ta.id, ta.group_name, ta.evolution_type, ta.evolution_date, 0 as depth, ARRAY[ta.id] as path
  FROM threat_actors ta
  WHERE ta.id = actor_id
  
  UNION ALL
  
  -- Recursive case: find predecessors and successors
  SELECT ta.id, ta.group_name, ta.evolution_type, ta.evolution_date, ae.depth + 1, ae.path || ta.id
  FROM threat_actors ta
  JOIN actor_evolution ae ON (
    ta.parent_group_id = ae.id OR 
    ta.id = ANY(SELECT unnest(successor_group_ids) FROM threat_actors WHERE id = ae.id)
  )
  WHERE ae.depth < 10 AND ta.id != ALL(ae.path) -- Prevent cycles
)
SELECT * FROM actor_evolution ORDER BY depth;
$$ LANGUAGE SQL STABLE;

-- Function to calculate behavioral similarity between threat actors
CREATE OR REPLACE FUNCTION calculate_behavioral_similarity(actor1_id UUID, actor2_id UUID)
RETURNS DECIMAL(3,2) AS $$
DECLARE
  similarity_score DECIMAL(3,2) := 0.0;
  common_ttps INTEGER := 0;
  total_ttps INTEGER := 0;
  common_targets INTEGER := 0;
BEGIN
  -- Calculate TTP overlap
  SELECT COUNT(*) INTO common_ttps
  FROM ttps t1 
  JOIN ttps t2 ON t1.mitre_technique_id = t2.mitre_technique_id
  WHERE t1.threat_actor_id = actor1_id AND t2.threat_actor_id = actor2_id;
  
  SELECT COUNT(DISTINCT mitre_technique_id) INTO total_ttps
  FROM ttps 
  WHERE threat_actor_id IN (actor1_id, actor2_id) AND mitre_technique_id IS NOT NULL;
  
  -- Calculate target overlap
  SELECT COUNT(*) INTO common_targets
  FROM (
    SELECT UNNEST(target_industries) as industry FROM threat_actors WHERE id = actor1_id
    INTERSECT
    SELECT UNNEST(target_industries) as industry FROM threat_actors WHERE id = actor2_id
  ) common_industries;
  
  -- Calculate similarity score
  IF total_ttps > 0 THEN
    similarity_score := (common_ttps::DECIMAL / total_ttps) * 0.6 + LEAST(common_targets::DECIMAL / 5, 1.0) * 0.4;
  END IF;
  
  RETURN LEAST(1.0, similarity_score);
END;
$$ LANGUAGE plpgsql STABLE;

-- Auto-update timestamps
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply update triggers
CREATE TRIGGER update_threat_actors_updated_at BEFORE UPDATE ON threat_actors 
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER update_iocs_updated_at BEFORE UPDATE ON iocs 
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =====================================================
-- SEED DATA (Known Threat Actors for Testing)
-- =====================================================

INSERT INTO threat_actors (group_name, aliases, status, primary_motivation, target_industries, sophistication_level) VALUES
('LockBit', ARRAY['LockBit 2.0', 'LockBit 3.0']::TEXT[], 'active', 'financial', ARRAY['healthcare', 'financial', 'government']::TEXT[], 'advanced'),
('BlackCat', ARRAY['ALPHV', 'BlackCat/ALPHV']::TEXT[], 'active', 'financial', ARRAY['healthcare', 'manufacturing', 'technology']::TEXT[], 'advanced'),
('Akira', ARRAY['Akira Group']::TEXT[], 'active', 'financial', ARRAY['healthcare', 'education', 'financial']::TEXT[], 'intermediate'),
('Qilin', ARRAY['Agenda']::TEXT[], 'active', 'financial', ARRAY['healthcare', 'government']::TEXT[], 'advanced'),
('RansomHub', ARRAY[]::TEXT[], 'active', 'financial', ARRAY['healthcare', 'financial', 'government']::TEXT[], 'advanced'),
('Dispossessor', ARRAY[]::TEXT[], 'active', 'financial', ARRAY['healthcare', 'biotech']::TEXT[], 'intermediate')
ON CONFLICT (group_name) DO NOTHING;

-- Insert example evolution relationship (BlackCat -> RansomHub personnel overlap)
INSERT INTO entity_relationships (source_type, source_id, target_type, target_id, relationship_type, relationship_strength, evidence_sources)
SELECT 
  'threat_actor', 
  (SELECT id FROM threat_actors WHERE group_name = 'BlackCat'), 
  'threat_actor', 
  (SELECT id FROM threat_actors WHERE group_name = 'RansomHub'),
  'personnel_overlap',
  85,
  ARRAY['law_enforcement_reports', 'infrastructure_analysis']::TEXT[]
WHERE EXISTS (SELECT 1 FROM threat_actors WHERE group_name = 'BlackCat') 
  AND EXISTS (SELECT 1 FROM threat_actors WHERE group_name = 'RansomHub')
ON CONFLICT DO NOTHING;

-- Record migration completion
INSERT INTO _migrations (migration_name, success) VALUES ('dolon_complete_schema', true);

-- =====================================================
-- 🎉 SETUP COMPLETE!
-- =====================================================
-- 
-- Your Dolon Threat Intelligence database is ready!
-- 
-- Key Features Now Available:
-- ✓ Threat actor evolution tracking (splits, mergers, rebrands)
-- ✓ Behavioral attribution ("creatures of habit" analysis)  
-- ✓ Graph-based relationship mapping
-- ✓ Vector semantic search capabilities
-- ✓ Customer-specific risk assessment
-- 
-- Next Steps:
-- 1. Update your .env.local with the new project credentials:
--    DOLON_SUPABASE_URL="https://your-project.supabase.co"
--    DOLON_SUPABASE_ANON_KEY="your-anon-key"
--    DOLON_SUPABASE_SERVICE_KEY="your-service-key"
-- 
-- 2. Install new dependencies:
--    npm install
-- 
-- 3. Migrate your existing data:
--    npm run migrate-to-dolon
-- 
-- 4. Start collecting intelligence:
--    npm run collect-iocs
-- 
-- 5. Launch the dashboard:
--    npm run dashboard
-- 
-- Happy threat hunting! 🕵️‍♂️
-- =====================================================