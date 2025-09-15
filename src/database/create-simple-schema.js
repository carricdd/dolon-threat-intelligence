import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';

// Load environment variables
const envPath = path.resolve(process.cwd(), '.env.local');
if (fs.existsSync(envPath)) {
  dotenv.config({ path: envPath });
}

const supabaseUrl = process.env.DOLON_SUPABASE_URL;
const supabaseKey = process.env.DOLON_SUPABASE_SERVICE_KEY;

if (!supabaseUrl || !supabaseKey) {
  console.error('❌ Missing Supabase credentials in .env.local');
  process.exit(1);
}

const supabase = createClient(supabaseUrl, supabaseKey);

async function createSimpleSchema() {
  console.log('🔧 Creating simple schema for immediate use...\n');
  
  try {
    // Create threat_actors table with simple structure
    console.log('Creating threat_actors table...');
    const { error: threatActorError } = await supabase.rpc('exec_sql', {
      sql: `
        CREATE TABLE IF NOT EXISTS threat_actors (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          name VARCHAR(200) UNIQUE NOT NULL,
          aliases TEXT[] DEFAULT '{}',
          first_seen DATE,
          last_seen DATE,
          status VARCHAR(50) DEFAULT 'active',
          sophistication_level VARCHAR(50),
          primary_targets TEXT[] DEFAULT '{}',
          created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
        );
      `
    });
    
    if (threatActorError) {
      console.error('❌ Error creating threat_actors:', threatActorError);
    } else {
      console.log('✅ threat_actors table created');
    }
    
    // Create incidents table
    console.log('Creating incidents table...');
    const { error: incidentError } = await supabase.rpc('exec_sql', {
      sql: `
        CREATE TABLE IF NOT EXISTS incidents (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          title VARCHAR(500) NOT NULL,
          description TEXT,
          incident_type VARCHAR(100),
          severity VARCHAR(50),
          status VARCHAR(50),
          date_discovered DATE,
          threat_actor_attribution VARCHAR(200),
          industries_affected TEXT[] DEFAULT '{}',
          countries_affected TEXT[] DEFAULT '{}',
          latitude DECIMAL(10, 8),
          longitude DECIMAL(11, 8),
          confidence_level VARCHAR(50),
          source VARCHAR(200),
          tags TEXT[] DEFAULT '{}',
          created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
        );
      `
    });
    
    if (incidentError) {
      console.error('❌ Error creating incidents:', incidentError);
    } else {
      console.log('✅ incidents table created');
    }
    
    // Create victims table
    console.log('Creating victims table...');
    const { error: victimError } = await supabase.rpc('exec_sql', {
      sql: `
        CREATE TABLE IF NOT EXISTS victims (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          name VARCHAR(500) NOT NULL,
          industry VARCHAR(200),
          country VARCHAR(200),
          discovered_date DATE,
          threat_actor VARCHAR(200),
          attack_type VARCHAR(100),
          status VARCHAR(50),
          estimated_records INTEGER,
          source VARCHAR(200),
          confidence_level VARCHAR(50),
          created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
        );
      `
    });
    
    if (victimError) {
      console.error('❌ Error creating victims:', victimError);
    } else {
      console.log('✅ victims table created');
    }
    
    console.log('\n🎉 Simple schema created successfully!');
    console.log('ℹ️  You can now run the populate script to add real data.');
    
  } catch (error) {
    console.error('❌ Schema creation failed:', error);
  }
}

createSimpleSchema();