import { config } from 'dotenv';
import fs from 'fs-extra';
import { exec } from 'child_process';
import { promisify } from 'util';
import { logger } from '../utils/logger.js';

const execAsync = promisify(exec);

// Load environment variables
config({ path: '.env.local' });

export class SyncManager {
  constructor() {
    this.machineId = process.env.MACHINE_ID || 'unknown';
    this.syncBranch = process.env.GIT_SYNC_BRANCH || 'threat-intel-sync';
    this.syncEnabled = process.env.SYNC_ENABLED === 'true';
    this.backupDir = 'database/backups';
    this.exportsDir = 'exports';
  }

  async initialize() {
    if (!this.syncEnabled) {
      logger.warn('Sync is disabled in environment configuration');
      return;
    }
    
    await fs.ensureDir(this.backupDir);
    await fs.ensureDir(this.exportsDir);
    logger.info('Sync manager initialized');
  }

  async createDatabaseBackup() {
    if (!process.env.DB_PASSWORD) {
      logger.warn('Database credentials not available - skipping backup');
      return null;
    }

    const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
    const backupFile = `${this.backupDir}/dolon-${this.machineId}-${timestamp}.sql`;

    try {
      const command = `pg_dump -h ${process.env.DB_HOST || 'localhost'} -p ${process.env.DB_PORT || 5432} -U ${process.env.DB_USER || 'dolon'} -d ${process.env.DB_NAME || 'dolon_threat_intel'} > ${backupFile}`;
      
      // Set password environment variable
      const env = { ...process.env, PGPASSWORD: process.env.DB_PASSWORD };
      
      await execAsync(command, { env });
      
      // Compress the backup
      await execAsync(`gzip ${backupFile}`);
      
      logger.info(`Database backup created: ${backupFile}.gz`);
      return `${backupFile}.gz`;
    } catch (error) {
      logger.error('Database backup failed:', error);
      return null;
    }
  }

  async exportData() {
    const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
    const exports = {};

    try {
      // Export IoCs if available
      const iocPath = 'data/iocs/ioc-database.json';
      if (await fs.pathExists(iocPath)) {
        const exportPath = `${this.exportsDir}/iocs-${this.machineId}-${timestamp}.json`;
        await fs.copy(iocPath, exportPath);
        exports.iocs = exportPath;
      }

      // Export victims if available
      const victimPath = 'data/victims/victims.json';
      if (await fs.pathExists(victimPath)) {
        const exportPath = `${this.exportsDir}/victims-${this.machineId}-${timestamp}.json`;
        await fs.copy(victimPath, exportPath);
        exports.victims = exportPath;
      }

      // Export threat actors if available
      const actorPath = 'data/threat-actors/actors.json';
      if (await fs.pathExists(actorPath)) {
        const exportPath = `${this.exportsDir}/actors-${this.machineId}-${timestamp}.json`;
        await fs.copy(actorPath, exportPath);
        exports.actors = exportPath;
      }

      logger.info(`Data exports completed: ${Object.keys(exports).length} datasets exported`);
      return exports;
    } catch (error) {
      logger.error('Data export failed:', error);
      return {};
    }
  }

  async gitSync(operation = 'full') {
    try {
      switch (operation) {
        case 'push':
          await this.gitPush();
          break;
        case 'pull':
          await this.gitPull();
          break;
        case 'full':
        default:
          await this.gitPush();
          await this.gitPull();
          break;
      }
    } catch (error) {
      logger.error(`Git sync (${operation}) failed:`, error);
    }
  }

  async gitPush() {
    try {
      // Create or switch to sync branch
      try {
        await execAsync(`git checkout -B ${this.syncBranch}`);
      } catch {
        await execAsync(`git checkout ${this.syncBranch}`);
      }

      // Add sync-related files
      await execAsync(`git add ${this.backupDir}/ ${this.exportsDir}/ data/ logs/ || true`);

      // Commit with machine info
      const commitMsg = `Threat intel sync from ${this.machineId} - ${new Date().toISOString()}`;
      try {
        await execAsync(`git commit -m "${commitMsg}"`);
        await execAsync(`git push origin ${this.syncBranch}`);
        logger.info('Successfully pushed to remote repository');
      } catch (error) {
        if (!error.message.includes('nothing to commit')) {
          throw error;
        }
        logger.info('No changes to push');
      }
    } catch (error) {
      logger.error('Git push failed:', error);
    }
  }

  async gitPull() {
    try {
      await execAsync(`git fetch origin ${this.syncBranch}`);
      await execAsync(`git merge origin/${this.syncBranch} --no-edit`);
      logger.info('Successfully pulled from remote repository');
    } catch (error) {
      logger.error('Git pull failed:', error);
    }
  }

  async cleanupOldBackups() {
    const retentionDays = parseInt(process.env.BACKUP_RETENTION_DAYS) || 30;
    
    try {
      // Clean old backups
      await execAsync(`find ${this.backupDir} -name "*.sql.gz" -mtime +${retentionDays} -delete || true`);
      
      // Clean old exports
      await execAsync(`find ${this.exportsDir} -name "*.json" -mtime +${retentionDays} -delete || true`);
      
      logger.info(`Cleaned up backups older than ${retentionDays} days`);
    } catch (error) {
      logger.error('Cleanup failed:', error);
    }
  }

  async performFullSync() {
    if (!this.syncEnabled) {
      logger.warn('Sync is disabled');
      return;
    }

    logger.info(`🔄 Starting full sync for machine: ${this.machineId}`);

    try {
      // Step 1: Create database backup
      await this.createDatabaseBackup();

      // Step 2: Export current data
      await this.exportData();

      // Step 3: Push to remote
      await this.gitSync('push');

      // Step 4: Pull latest from remote
      await this.gitSync('pull');

      // Step 5: Cleanup old files
      await this.cleanupOldBackups();

      logger.info('✅ Full sync completed successfully');
    } catch (error) {
      logger.error('❌ Full sync failed:', error);
    }
  }

  async performPushSync() {
    if (!this.syncEnabled) {
      logger.warn('Sync is disabled');
      return;
    }

    logger.info(`🔼 Starting push sync for machine: ${this.machineId}`);

    try {
      await this.createDatabaseBackup();
      await this.exportData();
      await this.gitSync('push');
      await this.cleanupOldBackups();
      
      logger.info('✅ Push sync completed successfully');
    } catch (error) {
      logger.error('❌ Push sync failed:', error);
    }
  }

  async performPullSync() {
    if (!this.syncEnabled) {
      logger.warn('Sync is disabled');
      return;
    }

    logger.info(`🔽 Starting pull sync for machine: ${this.machineId}`);

    try {
      await this.gitSync('pull');
      logger.info('✅ Pull sync completed successfully');
    } catch (error) {
      logger.error('❌ Pull sync failed:', error);
    }
  }
}

// CLI interface
async function main() {
  const operation = process.argv[2] || 'full';
  const sync = new SyncManager();
  
  await sync.initialize();
  
  switch (operation) {
    case 'push':
      await sync.performPushSync();
      break;
    case 'pull':
      await sync.performPullSync();
      break;
    case 'full':
    default:
      await sync.performFullSync();
      break;
  }
}

// Handle command line execution
if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(console.error);
}