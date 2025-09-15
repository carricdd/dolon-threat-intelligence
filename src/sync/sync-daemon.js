import { config } from 'dotenv';
import cron from 'node-cron';
import { SyncManager } from './sync-manager.js';
import { logger } from '../utils/logger.js';

// Load environment variables
config({ path: '.env.local' });

class SyncDaemon {
  constructor() {
    this.syncManager = new SyncManager();
    this.syncInterval = parseInt(process.env.SYNC_INTERVAL) || 300000; // 5 minutes default
    this.isRunning = false;
  }

  async initialize() {
    await this.syncManager.initialize();
    logger.info('Sync daemon initialized');
  }

  start() {
    if (this.isRunning) {
      logger.warn('Sync daemon is already running');
      return;
    }

    this.isRunning = true;
    logger.info(`🚀 Starting sync daemon with ${this.syncInterval/1000}s interval`);

    // Schedule sync every configured interval (default: 5 minutes)
    const cronPattern = this.getCronPattern(this.syncInterval);
    
    cron.schedule(cronPattern, async () => {
      logger.info('⏰ Scheduled sync triggered');
      try {
        await this.syncManager.performFullSync();
      } catch (error) {
        logger.error('Scheduled sync failed:', error);
      }
    });

    // Initial sync on startup
    setTimeout(async () => {
      logger.info('🔄 Performing initial sync on startup');
      try {
        await this.syncManager.performFullSync();
      } catch (error) {
        logger.error('Initial sync failed:', error);
      }
    }, 5000); // Wait 5 seconds after startup

    // Keep the process alive
    process.on('SIGINT', this.stop.bind(this));
    process.on('SIGTERM', this.stop.bind(this));

    logger.info('✅ Sync daemon started successfully');
  }

  stop() {
    if (!this.isRunning) {
      return;
    }

    logger.info('🛑 Stopping sync daemon...');
    this.isRunning = false;
    process.exit(0);
  }

  getCronPattern(intervalMs) {
    // Convert milliseconds to cron pattern
    const minutes = Math.floor(intervalMs / 60000);
    
    if (minutes < 1) {
      return '* * * * *'; // Every minute (minimum)
    } else if (minutes < 60) {
      return `*/${minutes} * * * *`; // Every N minutes
    } else {
      const hours = Math.floor(minutes / 60);
      return `0 */${hours} * * *`; // Every N hours
    }
  }
}

async function main() {
  const daemon = new SyncDaemon();
  
  try {
    await daemon.initialize();
    daemon.start();
    
    // Keep the daemon running
    setInterval(() => {
      // Health check
      if (!daemon.isRunning) {
        logger.error('Sync daemon stopped unexpectedly');
        process.exit(1);
      }
    }, 30000); // Check every 30 seconds
    
  } catch (error) {
    logger.error('Failed to start sync daemon:', error);
    process.exit(1);
  }
}

// Handle command line execution
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}