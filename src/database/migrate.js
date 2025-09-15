#!/usr/bin/env node
import { config } from 'dotenv';
import { DataMigrator } from './migrator.js';
import { logger } from '../utils/logger.js';

// Load environment variables
config({ path: '.env.local' });

async function runMigration() {
  const migrator = new DataMigrator();
  
  try {
    logger.info('🔄 Starting Dolon database migration...');
    
    await migrator.initialize();
    const result = await migrator.migrateFromJSON();
    
    if (result.success) {
      logger.info(`✅ Migration completed successfully: ${result.recordsMigrated} records migrated`);
    } else {
      logger.error('❌ Migration failed');
      process.exit(1);
    }
    
  } catch (error) {
    logger.error('Migration error:', error);
    process.exit(1);
  } finally {
    await migrator.close();
  }
}

// Handle command line execution
if (import.meta.url === `file://${process.argv[1]}`) {
  runMigration();
}