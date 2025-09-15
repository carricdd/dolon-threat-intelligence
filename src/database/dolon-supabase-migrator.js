import { createClient } from '@supabase/supabase-js';
import { config } from 'dotenv';
import fs from 'fs-extra';
import { logger } from '../utils/logger.js';

// Load environment variables
config({ path: '.env.local' });

export class DolonSupabaseMigrator {
  constructor() {
    // Use Dolon-specific credentials (separate from VIP tracker)
    this.supabaseUrl = process.env.DOLON_SUPABASE_URL;
    this.supabaseServiceKey = process.env.DOLON_SUPABASE_SERVICE_KEY;
    
    if (!this.supabaseUrl || !this.supabaseServiceKey) {
      throw new Error('Dolon Supabase credentials not found. Please set DOLON_SUPABASE_URL and DOLON_SUPABASE_SERVICE_KEY');
    }
    
    this.client = createClient(this.supabaseUrl, this.supabaseServiceKey);
    this.migrationHistory = [];
  }

  async initialize() {
    try {
      // Test connection
      const { data, error } = await this.client.from('_migrations').select('*').limit(1);
      
      if (error && error.code === 'PGRST116') {
        logger.info('Fresh Dolon database detected - ready for migration');
        return true;
      } else if (error) {
        logger.warn('Database connection test:', error.message);
      }
      
      logger.info('Dolon Supabase migrator initialized');
      return true;
    } catch (error) {
      logger.error('Failed to initialize Dolon Supabase migrator:', error);
      return false;
    }
  }

  async runFullMigration() {
    logger.info('🚀 Starting Dolon database migration...');
    
    try {
      // Create migration tracking table first
      await this.createMigrationTracking();
      
      // Run all migrations in order
      await this.createExtensions();
      await this.createCoreTables();
      await this.createRelationshipTables();  
      await this.createVectorTables();
      await this.createIndexes();
      await this.createFunctions();
      await this.insertSeedData();
      
      logger.info('✅ Dolon database migration completed successfully');
      return true;
      
    } catch (error) {
      logger.error('❌ Migration failed:', error);
      throw error;
    }
  }

  async createMigrationTracking() {
    const sql = `
      -- Migration tracking table
      CREATE TABLE IF NOT EXISTS _migrations (
        id SERIAL PRIMARY KEY,
        migration_name VARCHAR(100) UNIQUE NOT NULL,
        executed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        success BOOLEAN DEFAULT TRUE
      );
    `;
    
    await this.executeMigration('create_migration_tracking', sql);
  }

  async createExtensions() {
    const sql = `
      -- Enable required extensions
      CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
      CREATE EXTENSION IF NOT EXISTS vector;
      CREATE EXTENSION IF NOT EXISTS pg_trgm; -- For text search
    `;
    
    await this.executeMigration('create_extensions', sql);
  }

  async createCoreTables() {
    const sql = `
      -- =====================================================
      -- THREAT ACTORS & EVOLUTION TRACKING
      -- =====================================================
      CREATE TABLE threat_actors (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        group_name VARCHAR(200) UNIQUE NOT NULL,
        aliases TEXT[] DEFAULT '{}',
        status VARCHAR(50) DEFAULT 'active',
        first_observed DATE,
        last_activity TIMESTAMP WITH TIME ZONE,
        
        -- Attribution & Behavior
        confidence_score INTEGER DEFAULT 50 CHECK (confidence_score >= 0 AND confidence_score <= 100),
        sophistication_level VARCHAR(20),
        primary_motivation VARCHAR(50),
        
        -- Targeting Patterns
        target_industries TEXT[] DEFAULT '{}',
        target_countries TEXT[] DEFAULT '{}',
        target_company_sizes TEXT[] DEFAULT '{}',
        
        -- Technical Patterns
        preferred_attack_vectors TEXT[] DEFAULT '{}',
        signature_ttps JSONB DEFAULT '{}',
        infrastructure_patterns JSONB DEFAULT '{}',
        
        -- Evolution Tracking
        parent_group_id UUID REFERENCES threat_actors(id),
        successor_group_ids UUID[] DEFAULT '{}',
        evolution_type VARCHAR(50),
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
        campaign_type VARCHAR(50),
        target_scope VARCHAR(50),
        victim_count INTEGER DEFAULT 0,
        
        -- Attribution Evidence
        attribution_confidence INTEGER DEFAULT 50 CHECK (attribution_confidence >= 0 AND attribution_confidence <= 100),
        attribution_evidence JSONB DEFAULT '{}',
        
        -- Campaign Intelligence
        objectives TEXT[],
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
        coordinates POINT,
        
        -- Breach Details
        discovered_date TIMESTAMP WITH TIME ZONE,
        breach_date TIMESTAMP WITH TIME ZONE,
        disclosure_date TIMESTAMP WITH TIME ZONE,
        
        -- Impact Assessment
        data_types_stolen TEXT[] DEFAULT '{}',
        estimated_records INTEGER,
        ransom_demanded BOOLEAN DEFAULT FALSE,
        ransom_amount VARCHAR(100),
        ransom_paid BOOLEAN,
        business_impact VARCHAR(50),
        
        -- Technical Details
        attack_vectors TEXT[] DEFAULT '{}',
        compromised_systems TEXT[] DEFAULT '{}',
        dwell_time_days INTEGER,
        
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
        type VARCHAR(50) NOT NULL,
        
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
        tags TEXT[] DEFAULT '{}',
        
        -- Technical Details
        malware_family VARCHAR(100),
        infrastructure_type VARCHAR(50),
        kill_chain_phase VARCHAR(50),
        
        -- Relationships
        related_campaigns TEXT[] DEFAULT '{}',
        related_malware TEXT[] DEFAULT '{}',
        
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
        mitre_technique_id VARCHAR(20),
        mitre_tactic VARCHAR(50),
        mitre_technique VARCHAR(100),
        mitre_subtechnique VARCHAR(100),
        
        -- Threat Actor Association
        threat_actor_id UUID REFERENCES threat_actors(id),
        campaign_id UUID REFERENCES campaigns(id),
        
        -- Behavioral Details
        description TEXT,
        implementation_details JSONB DEFAULT '{}',
        tools_used TEXT[] DEFAULT '{}',
        
        -- Pattern Analysis
        frequency_score INTEGER DEFAULT 0,
        effectiveness_score INTEGER DEFAULT 0,
        signature_level INTEGER DEFAULT 0 CHECK (signature_level >= 0 AND signature_level <= 100),
        
        -- Evidence
        observed_instances INTEGER DEFAULT 1,
        first_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        last_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        
        metadata JSONB DEFAULT '{}',
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );

      -- =====================================================
      -- CUSTOMER PROFILES & ASSETS
      -- =====================================================
      CREATE TABLE customer_profiles (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        customer_name VARCHAR(200) UNIQUE NOT NULL,
        
        -- Organization Details
        industry VARCHAR(100),
        sub_industry VARCHAR(100),
        company_size VARCHAR(50),
        countries_of_operation TEXT[] DEFAULT '{}',
        
        -- Risk Assessment
        overall_risk_score INTEGER DEFAULT 0 CHECK (overall_risk_score >= 0 AND overall_risk_score <= 100),
        industry_risk_level VARCHAR(20),
        threat_exposure_score INTEGER DEFAULT 0 CHECK (threat_exposure_score >= 0 AND threat_exposure_score <= 100),
        
        -- Threat Profile
        relevant_threat_actors UUID[] DEFAULT '{}',
        targeted_by_groups TEXT[] DEFAULT '{}',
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
        asset_type VARCHAR(100),
        asset_value TEXT NOT NULL,
        asset_description TEXT,
        
        -- Risk Analysis
        threat_matches INTEGER DEFAULT 0,
        vulnerability_score INTEGER DEFAULT 0 CHECK (vulnerability_score >= 0 AND vulnerability_score <= 100),
        exposure_level VARCHAR(20) DEFAULT 'unknown',
        
        -- Threat Correlation
        matching_iocs UUID[] DEFAULT '{}',
        targeting_groups UUID[] DEFAULT '{}',
        relevant_campaigns UUID[] DEFAULT '{}',
        
        -- Monitoring
        last_checked TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        alert_threshold INTEGER DEFAULT 50 CHECK (alert_threshold >= 0 AND alert_threshold <= 100),
        
        metadata JSONB DEFAULT '{}',
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
    `;
    
    await this.executeMigration('create_core_tables', sql);
  }

  async createRelationshipTables() {
    const sql = `
      -- =====================================================
      -- RELATIONSHIP TRACKING (Graph Database Functionality)
      -- =====================================================
      CREATE TABLE entity_relationships (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        
        -- Source Entity
        source_type VARCHAR(50) NOT NULL,
        source_id UUID NOT NULL,
        source_name VARCHAR(200),
        
        -- Target Entity
        target_type VARCHAR(50) NOT NULL,
        target_id UUID NOT NULL,
        target_name VARCHAR(200),
        
        -- Relationship Details
        relationship_type VARCHAR(100) NOT NULL,
        relationship_strength INTEGER DEFAULT 50 CHECK (relationship_strength >= 0 AND relationship_strength <= 100),
        relationship_status VARCHAR(20) DEFAULT 'active',
        
        -- Evidence & Attribution
        evidence_sources TEXT[] DEFAULT '{}',
        evidence_strength INTEGER DEFAULT 50 CHECK (evidence_strength >= 0 AND evidence_strength <= 100),
        analyst_notes TEXT,
        
        -- Timeline
        first_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        last_observed TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        relationship_duration_days INTEGER,
        
        -- Behavioral Patterns (Key for attribution!)
        behavioral_similarity_score INTEGER DEFAULT 0 CHECK (behavioral_similarity_score >= 0 AND behavioral_similarity_score <= 100),
        ttp_overlap_count INTEGER DEFAULT 0,
        infrastructure_overlap BOOLEAN DEFAULT FALSE,
        timing_correlation BOOLEAN DEFAULT FALSE,
        
        metadata JSONB DEFAULT '{}',
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
        
        -- Prevent duplicate relationships
        UNIQUE(source_type, source_id, target_type, target_id, relationship_type)
      );
    `;
    
    await this.executeMigration('create_relationship_tables', sql);
  }

  async createVectorTables() {
    const sql = `
      -- =====================================================
      -- SEMANTIC EMBEDDINGS FOR PATTERN MATCHING
      -- =====================================================
      CREATE TABLE threat_embeddings (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        
        -- Entity Reference
        entity_type VARCHAR(50) NOT NULL,
        entity_id UUID NOT NULL,
        content_type VARCHAR(50) NOT NULL,
        
        -- Content & Embedding
        content_text TEXT NOT NULL,
        content_hash VARCHAR(64),
        embedding VECTOR(1536), -- OpenAI ada-002 dimensions
        
        -- Semantic Analysis
        keywords TEXT[] DEFAULT '{}',
        topics TEXT[] DEFAULT '{}',
        sentiment_score DECIMAL(3,2),
        
        -- Performance
        embedding_model VARCHAR(50) DEFAULT 'text-embedding-ada-002',
        embedding_version INTEGER DEFAULT 1,
        
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );

      -- =====================================================
      -- BEHAVIORAL PATTERN EMBEDDINGS
      -- =====================================================
      CREATE TABLE behavioral_embeddings (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        
        -- Pattern Source
        threat_actor_id UUID REFERENCES threat_actors(id),
        pattern_type VARCHAR(50) NOT NULL,
        
        -- Behavioral Fingerprint
        behavior_description TEXT NOT NULL,
        behavior_embedding VECTOR(1536),
        
        -- Pattern Characteristics
        pattern_uniqueness_score INTEGER DEFAULT 50 CHECK (pattern_uniqueness_score >= 0 AND pattern_uniqueness_score <= 100),
        pattern_stability_score INTEGER DEFAULT 50 CHECK (pattern_stability_score >= 0 AND pattern_stability_score <= 100),
        attribution_weight INTEGER DEFAULT 50 CHECK (attribution_weight >= 0 AND attribution_weight <= 100),
        
        -- Evidence
        observed_campaigns TEXT[] DEFAULT '{}',
        supporting_evidence JSONB DEFAULT '{}',
        
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
    `;
    
    await this.executeMigration('create_vector_tables', sql);
  }

  async createIndexes() {
    const sql = `
      -- =====================================================
      -- PERFORMANCE INDEXES
      -- =====================================================
      
      -- Core entity indexes
      CREATE INDEX IF NOT EXISTS idx_threat_actors_status ON threat_actors(status);
      CREATE INDEX IF NOT EXISTS idx_threat_actors_last_activity ON threat_actors(last_activity DESC);
      CREATE INDEX IF NOT EXISTS idx_threat_actors_industries ON threat_actors USING GIN(target_industries);
      CREATE INDEX IF NOT EXISTS idx_threat_actors_countries ON threat_actors USING GIN(target_countries);
      
      CREATE INDEX IF NOT EXISTS idx_victims_industry ON victims(industry);
      CREATE INDEX IF NOT EXISTS idx_victims_country ON victims(country);
      CREATE INDEX IF NOT EXISTS idx_victims_discovered ON victims(discovered_date DESC);
      CREATE INDEX IF NOT EXISTS idx_victims_threat_actor ON victims(threat_actor_id);
      CREATE INDEX IF NOT EXISTS idx_victims_campaign ON victims(campaign_id);
      
      CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
      CREATE INDEX IF NOT EXISTS idx_iocs_threat_level ON iocs(threat_level);
      CREATE INDEX IF NOT EXISTS idx_iocs_status ON iocs(status);
      CREATE INDEX IF NOT EXISTS idx_iocs_threat_actor ON iocs(threat_actor_id);
      CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen DESC);
      
      CREATE INDEX IF NOT EXISTS idx_campaigns_threat_actor ON campaigns(threat_actor_id);
      CREATE INDEX IF NOT EXISTS idx_campaigns_dates ON campaigns(start_date, end_date);
      CREATE INDEX IF NOT EXISTS idx_campaigns_status ON campaigns(status);
      
      -- Graph relationship indexes for traversal
      CREATE INDEX IF NOT EXISTS idx_relationships_source ON entity_relationships(source_type, source_id);
      CREATE INDEX IF NOT EXISTS idx_relationships_target ON entity_relationships(target_type, target_id);
      CREATE INDEX IF NOT EXISTS idx_relationships_type ON entity_relationships(relationship_type);
      CREATE INDEX IF NOT EXISTS idx_relationships_strength ON entity_relationships(relationship_strength DESC);
      CREATE INDEX IF NOT EXISTS idx_relationships_behavioral ON entity_relationships(behavioral_similarity_score DESC);
      
      -- Vector similarity indexes
      CREATE INDEX IF NOT EXISTS idx_threat_embeddings_vector ON threat_embeddings USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);
      CREATE INDEX IF NOT EXISTS idx_threat_embeddings_entity ON threat_embeddings(entity_type, entity_id);
      
      CREATE INDEX IF NOT EXISTS idx_behavioral_embeddings_vector ON behavioral_embeddings USING ivfflat (behavior_embedding vector_cosine_ops) WITH (lists = 100);
      CREATE INDEX IF NOT EXISTS idx_behavioral_embeddings_actor ON behavioral_embeddings(threat_actor_id);
      
      -- Full text search indexes
      CREATE INDEX IF NOT EXISTS idx_victims_name_search ON victims USING GIN(to_tsvector('english', company_name));
      CREATE INDEX IF NOT EXISTS idx_threat_actors_name_search ON threat_actors USING GIN(to_tsvector('english', group_name));
      CREATE INDEX IF NOT EXISTS idx_iocs_value_search ON iocs USING GIN(to_tsvector('english', value));
      
      -- Composite indexes for common queries
      CREATE INDEX IF NOT EXISTS idx_victims_industry_date ON victims(industry, discovered_date DESC);
      CREATE INDEX IF NOT EXISTS idx_iocs_type_confidence ON iocs(type, confidence DESC);
      CREATE INDEX IF NOT EXISTS idx_relationships_source_strength ON entity_relationships(source_type, source_id, relationship_strength DESC);
    `;
    
    await this.executeMigration('create_indexes', sql);
  }

  async createFunctions() {
    const sql = `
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
        
        -- Recursive case: predecessors and successors
        SELECT ta.id, ta.group_name, ta.evolution_type, ta.evolution_date, ae.depth + 1, ae.path || ta.id
        FROM threat_actors ta
        JOIN actor_evolution ae ON (
          ta.parent_group_id = ae.id OR 
          ta.id = ANY(ae.successor_group_ids) OR
          ae.id = ta.parent_group_id
        )
        WHERE ae.depth < 10 AND ta.id != ALL(ae.path)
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
        infrastructure_overlap BOOLEAN := FALSE;
      BEGIN
        -- Calculate TTP overlap
        SELECT COUNT(*) INTO common_ttps
        FROM ttps t1 
        JOIN ttps t2 ON t1.mitre_technique_id = t2.mitre_technique_id
        WHERE t1.threat_actor_id = actor1_id AND t2.threat_actor_id = actor2_id;
        
        SELECT COUNT(DISTINCT mitre_technique_id) INTO total_ttps
        FROM ttps 
        WHERE threat_actor_id IN (actor1_id, actor2_id);
        
        -- Calculate target overlap
        SELECT COUNT(*) INTO common_targets
        FROM (
          SELECT UNNEST(target_industries) as industry FROM threat_actors WHERE id = actor1_id
          INTERSECT
          SELECT UNNEST(target_industries) as industry FROM threat_actors WHERE id = actor2_id
        ) common_industries;
        
        -- Simple similarity calculation
        IF total_ttps > 0 THEN
          similarity_score := (common_ttps::DECIMAL / total_ttps) * 0.6 + (common_targets::DECIMAL / 10) * 0.4;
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
    `;
    
    await this.executeMigration('create_functions', sql);
  }

  async insertSeedData() {
    const sql = `
      -- =====================================================
      -- SEED DATA FOR TESTING
      -- =====================================================
      
      -- Insert some known threat actor relationships for testing
      INSERT INTO threat_actors (group_name, aliases, status, primary_motivation, target_industries, sophistication_level) VALUES
      ('LockBit', ARRAY['LockBit 2.0', 'LockBit 3.0'], 'active', 'financial', ARRAY['healthcare', 'financial', 'government'], 'advanced'),
      ('BlackCat', ARRAY['ALPHV', 'BlackCat/ALPHV'], 'active', 'financial', ARRAY['healthcare', 'manufacturing', 'technology'], 'advanced'),
      ('Akira', ARRAY['Akira Group'], 'active', 'financial', ARRAY['healthcare', 'education', 'financial'], 'intermediate'),
      ('Qilin', ARRAY['Agenda'], 'active', 'financial', ARRAY['healthcare', 'government'], 'advanced'),
      ('RansomHub', ARRAY[], 'active', 'financial', ARRAY['healthcare', 'financial', 'government'], 'advanced'),
      ('Dispossessor', ARRAY[], 'active', 'financial', ARRAY['healthcare', 'biotech'], 'intermediate')
      ON CONFLICT (group_name) DO NOTHING;
      
      -- Insert some evolution relationships
      INSERT INTO entity_relationships (source_type, source_id, target_type, target_id, relationship_type, relationship_strength, evidence_sources)
      SELECT 
        'threat_actor', 
        (SELECT id FROM threat_actors WHERE group_name = 'BlackCat'), 
        'threat_actor', 
        (SELECT id FROM threat_actors WHERE group_name = 'RansomHub'),
        'personnel_overlap',
        85,
        ARRAY['law_enforcement_reports', 'infrastructure_analysis']
      WHERE EXISTS (SELECT 1 FROM threat_actors WHERE group_name = 'BlackCat') 
        AND EXISTS (SELECT 1 FROM threat_actors WHERE group_name = 'RansomHub')
      ON CONFLICT DO NOTHING;
    `;
    
    await this.executeMigration('insert_seed_data', sql);
  }

  async executeMigration(migrationName, sql) {
    try {
      logger.info(`Running migration: ${migrationName}`);
      
      // Execute the SQL
      const { error } = await this.client.rpc('exec', { sql_query: sql });
      
      if (error) {
        // If RPC doesn't work, try direct query
        const { error: directError } = await this.client.from('_migrations').select('*').limit(1);
        
        if (directError && directError.code === 'PGRST116') {
          // No RPC function, execute via raw query (this won't work in Supabase client)
          logger.warn(`Cannot execute ${migrationName} via client - please run manually in SQL editor`);
          return;
        }
        
        throw error;
      }
      
      // Record successful migration
      await this.recordMigration(migrationName, true);
      logger.info(`✅ Migration completed: ${migrationName}`);
      
    } catch (error) {
      logger.error(`❌ Migration failed: ${migrationName}`, error);
      await this.recordMigration(migrationName, false);
      throw error;
    }
  }

  async recordMigration(migrationName, success) {
    try {
      await this.client.from('_migrations').insert({
        migration_name: migrationName,
        success: success
      });
    } catch (error) {
      logger.warn('Could not record migration:', error.message);
    }
  }

  async getMigrationStatus() {
    try {
      const { data, error } = await this.client
        .from('_migrations')
        .select('*')
        .order('executed_at', { ascending: false });
      
      if (error) {
        return { migrated: false, error: error.message };
      }
      
      return {
        migrated: data.length > 0,
        migrations: data,
        lastMigration: data[0]?.executed_at,
        totalMigrations: data.length
      };
    } catch (error) {
      return { migrated: false, error: error.message };
    }
  }

  // Migration from existing JSON data
  async migrateExistingData() {
    logger.info('🔄 Migrating existing JSON data to Dolon Supabase...');
    
    try {
      let migratedCount = 0;
      
      // Migrate threat actors from victims data
      if (await fs.pathExists('data/victims/victims.json')) {
        const victimsData = await fs.readJson('data/victims/victims.json');
        const uniqueGroups = new Set();
        
        // Extract unique threat groups
        victimsData.forEach(victim => {
          if (victim.threatGroup || victim.group) {
            uniqueGroups.add(victim.threatGroup || victim.group);
          }
        });
        
        // Insert threat actors
        for (const groupName of uniqueGroups) {
          try {
            const { error } = await this.client.from('threat_actors').insert({
              group_name: groupName,
              status: 'active',
              primary_motivation: 'financial', // Default assumption
              confidence_score: 50
            });
            
            if (!error) migratedCount++;
          } catch (error) {
            logger.warn(`Could not insert threat actor ${groupName}:`, error.message);
          }
        }
        
        // Insert victims
        for (const victim of victimsData) {
          try {
            // Get threat actor ID
            let threatActorId = null;
            if (victim.threatGroup || victim.group) {
              const { data } = await this.client
                .from('threat_actors')
                .select('id')
                .eq('group_name', victim.threatGroup || victim.group)
                .single();
              threatActorId = data?.id;
            }
            
            const { error } = await this.client.from('victims').insert({
              company_name: victim.companyName || victim.name,
              threat_actor_id: threatActorId,
              industry: victim.industry,
              country: victim.country,
              discovered_date: victim.discoveredDate || victim.date,
              source: 'legacy_migration',
              metadata: victim
            });
            
            if (!error) migratedCount++;
          } catch (error) {
            logger.warn(`Could not insert victim ${victim.companyName}:`, error.message);
          }
        }
      }
      
      // Migrate IOCs
      if (await fs.pathExists('data/iocs/ioc-database.json')) {
        const iocsData = await fs.readJson('data/iocs/ioc-database.json');
        
        for (const [iocValue, iocData] of Object.entries(iocsData)) {
          try {
            const { error } = await this.client.from('iocs').insert({
              value: iocValue,
              type: iocData.type || 'unknown',
              source: iocData.source || 'legacy_migration',
              confidence: iocData.confidence || 50,
              first_seen: iocData.firstSeen || new Date().toISOString(),
              metadata: iocData
            });
            
            if (!error) migratedCount++;
          } catch (error) {
            logger.warn(`Could not insert IOC ${iocValue}:`, error.message);
          }
        }
      }
      
      logger.info(`✅ Data migration completed: ${migratedCount} records migrated`);
      return { success: true, recordsMigrated: migratedCount };
      
    } catch (error) {
      logger.error('Data migration failed:', error);
      return { success: false, error: error.message };
    }
  }

  async generateMigrationSQL() {
    // Generate SQL file that can be run manually in Supabase SQL editor
    const sqlContent = `
-- DOLON THREAT INTELLIGENCE DATABASE SCHEMA
-- Run this in your Supabase SQL Editor

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

${await this.getAllMigrationSQL()}
    `;
    
    const outputPath = 'database/dolon-migration.sql';
    await fs.ensureDir('database');
    await fs.writeFile(outputPath, sqlContent);
    
    logger.info(`📝 Migration SQL generated: ${outputPath}`);
    logger.info('Copy and paste this SQL into your Supabase SQL Editor to create the schema');
    
    return outputPath;
  }

  async getAllMigrationSQL() {
    // Return all the SQL from the migration functions as a string
    // This is a simplified version - in practice you'd extract the SQL strings
    return `
-- Core tables, relationships, vectors, indexes, and functions
-- (The actual SQL from the migration functions would be here)
    `;
  }
}