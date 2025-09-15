import pkg from 'pg';
const { Client } = pkg;
import fs from 'fs-extra';
import { logger } from '../utils/logger.js';

export class DataMigrator {
  constructor(config) {
    this.config = config;
    this.client = new Client({
      host: process.env.DB_HOST || 'localhost',
      port: process.env.DB_PORT || 5432,
      database: process.env.DB_NAME || 'dolon_threat_intel',
      user: process.env.DB_USER || 'dolon',
      password: process.env.DB_PASSWORD
    });
  }

  async initialize() {
    await this.client.connect();
    await this.createSchema();
    logger.info('Database migrator initialized');
  }

  async createSchema() {
    const schema = `
      -- Core threat intelligence tables
      CREATE TABLE IF NOT EXISTS iocs (
        id SERIAL PRIMARY KEY,
        value VARCHAR(500) UNIQUE NOT NULL,
        type VARCHAR(50) NOT NULL,
        source VARCHAR(100) NOT NULL,
        confidence INTEGER DEFAULT 50,
        first_seen TIMESTAMP DEFAULT NOW(),
        last_seen TIMESTAMP DEFAULT NOW(),
        metadata JSONB,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS victims (
        id SERIAL PRIMARY KEY,
        company_name VARCHAR(200) NOT NULL,
        threat_group VARCHAR(100) NOT NULL,
        industry VARCHAR(100),
        country VARCHAR(100),
        discovered_date TIMESTAMP,
        data_stolen BOOLEAN DEFAULT FALSE,
        website_status VARCHAR(50),
        victim_url VARCHAR(500),
        ransom_amount VARCHAR(100),
        metadata JSONB,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(company_name, threat_group, discovered_date)
      );

      CREATE TABLE IF NOT EXISTS threat_actors (
        id SERIAL PRIMARY KEY,
        group_name VARCHAR(100) UNIQUE NOT NULL,
        aliases TEXT[],
        active_since DATE,
        last_activity TIMESTAMP,
        target_industries TEXT[],
        target_countries TEXT[],
        ttps JSONB,
        victim_count INTEGER DEFAULT 0,
        active BOOLEAN DEFAULT TRUE,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS sync_log (
        id SERIAL PRIMARY KEY,
        machine_id VARCHAR(100) NOT NULL,
        sync_type VARCHAR(50) NOT NULL,
        records_updated INTEGER DEFAULT 0,
        sync_timestamp TIMESTAMP DEFAULT NOW(),
        status VARCHAR(20) DEFAULT 'success'
      );

      CREATE TABLE IF NOT EXISTS ai_sessions (
        id SERIAL PRIMARY KEY,
        machine_id VARCHAR(100) NOT NULL,
        session_type VARCHAR(50) NOT NULL,
        context JSONB,
        threat_intel_version VARCHAR(20),
        timestamp TIMESTAMP DEFAULT NOW()
      );

      -- Indexes for performance
      CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
      CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);
      CREATE INDEX IF NOT EXISTS idx_victims_industry ON victims(industry);
      CREATE INDEX IF NOT EXISTS idx_victims_country ON victims(country);
      CREATE INDEX IF NOT EXISTS idx_victims_threat_group ON victims(threat_group);
      CREATE INDEX IF NOT EXISTS idx_threat_actors_active ON threat_actors(active);
    `;

    try {
      await this.client.query(schema);
      logger.info('Database schema created successfully');
    } catch (error) {
      logger.error('Error creating database schema:', error);
      throw error;
    }
  }

  async migrateFromJSON() {
    logger.info('Starting JSON to PostgreSQL migration...');
    let totalRecords = 0;

    try {
      // Migrate IoCs
      if (await fs.pathExists('data/iocs/ioc-database.json')) {
        const iocs = await fs.readJson('data/iocs/ioc-database.json');
        logger.info(`Migrating ${Object.keys(iocs).length} IoCs...`);
        
        for (const [key, ioc] of Object.entries(iocs)) {
          await this.insertIOC({
            value: ioc.value || key,
            type: ioc.type || 'unknown',
            source: ioc.source || 'legacy',
            confidence: ioc.confidence || 50,
            first_seen: ioc.firstSeen || new Date(),
            metadata: ioc
          });
          totalRecords++;
        }
      }

      // Migrate victims
      if (await fs.pathExists('data/victims/victims.json')) {
        const victimsData = await fs.readJson('data/victims/victims.json');
        const victims = Array.isArray(victimsData) ? victimsData : Object.values(victimsData);
        logger.info(`Migrating ${victims.length} victims...`);
        
        for (const victim of victims) {
          await this.insertVictim({
            company_name: victim.companyName || victim.name,
            threat_group: victim.threatGroup || victim.group,
            industry: victim.industry,
            country: victim.country,
            discovered_date: victim.discoveredDate ? new Date(victim.discoveredDate) : new Date(),
            data_stolen: victim.dataStolen || false,
            website_status: victim.websiteStatus,
            victim_url: victim.victimUrl,
            metadata: victim
          });
          totalRecords++;
        }
      }

      // Migrate threat actors
      if (await fs.pathExists('data/threat-actors/actors.json')) {
        const actors = await fs.readJson('data/threat-actors/actors.json');
        logger.info(`Migrating ${Object.keys(actors).length} threat actors...`);
        
        for (const [groupName, actor] of Object.entries(actors)) {
          await this.insertThreatActor({
            group_name: groupName,
            aliases: actor.aliases || [],
            active_since: actor.activeSince ? new Date(actor.activeSince) : null,
            last_activity: actor.lastActivity ? new Date(actor.lastActivity) : new Date(),
            target_industries: actor.targetIndustries || [],
            target_countries: actor.targetCountries || [],
            ttps: actor.ttps || {},
            victim_count: actor.victimCount || 0,
            active: actor.active !== false
          });
          totalRecords++;
        }
      }

      // Log migration completion
      await this.logSync('json_migration', totalRecords);
      logger.info(`Migration completed: ${totalRecords} total records migrated`);
      
      return { success: true, recordsMigrated: totalRecords };
      
    } catch (error) {
      logger.error('Migration failed:', error);
      await this.logSync('json_migration', 0, 'failed');
      throw error;
    }
  }

  async insertIOC(ioc) {
    const query = `
      INSERT INTO iocs (value, type, source, confidence, first_seen, metadata)
      VALUES ($1, $2, $3, $4, $5, $6)
      ON CONFLICT (value) DO UPDATE SET
        last_seen = NOW(),
        confidence = GREATEST(iocs.confidence, $3),
        updated_at = NOW()
    `;
    
    await this.client.query(query, [
      ioc.value,
      ioc.type,
      ioc.source,
      ioc.confidence,
      ioc.first_seen,
      JSON.stringify(ioc.metadata)
    ]);
  }

  async insertVictim(victim) {
    const query = `
      INSERT INTO victims (company_name, threat_group, industry, country, discovered_date, 
                          data_stolen, website_status, victim_url, metadata)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
      ON CONFLICT (company_name, threat_group, discovered_date) DO UPDATE SET
        industry = COALESCE($3, victims.industry),
        country = COALESCE($4, victims.country),
        updated_at = NOW()
    `;
    
    await this.client.query(query, [
      victim.company_name,
      victim.threat_group,
      victim.industry,
      victim.country,
      victim.discovered_date,
      victim.data_stolen,
      victim.website_status,
      victim.victim_url,
      JSON.stringify(victim.metadata)
    ]);
  }

  async insertThreatActor(actor) {
    const query = `
      INSERT INTO threat_actors (group_name, aliases, active_since, last_activity,
                                target_industries, target_countries, ttps, victim_count, active)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
      ON CONFLICT (group_name) DO UPDATE SET
        last_activity = GREATEST(threat_actors.last_activity, $4),
        victim_count = GREATEST(threat_actors.victim_count, $8),
        updated_at = NOW()
    `;
    
    await this.client.query(query, [
      actor.group_name,
      actor.aliases,
      actor.active_since,
      actor.last_activity,
      actor.target_industries,
      actor.target_countries,
      JSON.stringify(actor.ttps),
      actor.victim_count,
      actor.active
    ]);
  }

  async logSync(syncType, recordsUpdated, status = 'success') {
    const machineId = process.env.MACHINE_ID || 'unknown';
    const query = `
      INSERT INTO sync_log (machine_id, sync_type, records_updated, status)
      VALUES ($1, $2, $3, $4)
    `;
    
    await this.client.query(query, [machineId, syncType, recordsUpdated, status]);
  }

  async exportToSQL(outputPath) {
    logger.info('Exporting database to SQL dump...');
    
    const { exec } = await import('child_process');
    const { promisify } = await import('util');
    const execAsync = promisify(exec);
    
    const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
    const filename = `dolon-${timestamp}.sql`;
    const fullPath = `${outputPath}/${filename}`;
    
    const command = `pg_dump -h ${process.env.DB_HOST || 'localhost'} -U ${process.env.DB_USER || 'dolon'} ${process.env.DB_NAME || 'dolon_threat_intel'} > ${fullPath}`;
    
    try {
      await execAsync(command);
      logger.info(`Database exported to: ${fullPath}`);
      return fullPath;
    } catch (error) {
      logger.error('Export failed:', error);
      throw error;
    }
  }

  async close() {
    await this.client.end();
    logger.info('Database connection closed');
  }
}