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

async function checkDatabase() {
  console.log('🔍 Checking Supabase database contents...\n');
  
  try {
    // Check each main table for data directly
    const mainTables = ['incidents', 'threat_actors', 'victims', 'iocs', 'companies'];
    
    for (const tableName of mainTables) {
      try {
        const { data, error, count } = await supabase
          .from(tableName)
          .select('*', { count: 'exact', head: true });
          
        if (error && error.code !== '42P01') { // 42P01 = relation does not exist
          console.error(`❌ Error checking ${tableName}:`, error);
        } else if (error?.code === '42P01') {
          console.log(`⚠️  Table '${tableName}' does not exist`);
        } else {
          console.log(`📋 Table '${tableName}': ${count || 0} rows`);
          
          if (count && count > 0) {
            // Show first few rows
            const { data: sample } = await supabase
              .from(tableName)
              .select('*')
              .limit(3);
            console.log(`   Sample data:`, sample);
          }
        }
      } catch (err) {
        console.error(`❌ Error checking ${tableName}:`, err.message);
      }
    }
    
  } catch (error) {
    console.error('❌ Database check failed:', error);
  }
}

checkDatabase();