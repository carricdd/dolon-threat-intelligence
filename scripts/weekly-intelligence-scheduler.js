#!/usr/bin/env node

/**
 * WEEKLY INTELLIGENCE SCHEDULER
 * Automated weekly cross-reference system for comprehensive threat intelligence
 * 
 * This memorializes the automated process for running weekly intelligence collection
 * across all 85+ sources in darknet-resources.md
 */

import cron from 'node-cron';
import { ComprehensiveIntelligenceOrchestrator } from './comprehensive-intelligence-orchestrator.js';
import { logger } from '../src/utils/logger.js';
import fs from 'fs-extra';
import path from 'path';

class WeeklyIntelligenceScheduler {
  constructor() {
    this.schedulerConfig = {
      // Run every Monday at 2:00 AM UTC
      cronExpression: '0 2 * * 1',
      timezone: 'UTC',
      runOnStartup: false,
      maxRuntime: 6 * 60 * 60 * 1000, // 6 hours max
      logPath: 'output/scheduler-logs'
    };
    
    this.isRunning = false;
    this.lastRun = null;
    this.nextRun = null;
  }

  /**
   * Start the weekly intelligence collection scheduler
   */
  async startScheduler() {
    console.log('⏰ WEEKLY INTELLIGENCE SCHEDULER STARTING...\n');
    
    await fs.ensureDir(this.schedulerConfig.logPath);
    
    // Log scheduler startup
    await this.logSchedulerEvent('scheduler_started', {
      cron_expression: this.schedulerConfig.cronExpression,
      timezone: this.schedulerConfig.timezone,
      max_runtime_hours: this.schedulerConfig.maxRuntime / 1000 / 60 / 60
    });
    
    // Schedule the comprehensive intelligence collection
    const task = cron.schedule(this.schedulerConfig.cronExpression, async () => {
      await this.runScheduledCollection();
    }, {
      scheduled: false,
      timezone: this.schedulerConfig.timezone
    });
    
    // Calculate next run time
    this.calculateNextRun();
    
    // Start the scheduler
    task.start();
    
    console.log('📅 Weekly Intelligence Collection Scheduled:');
    console.log(`   ⏰ Schedule: Every Monday at 2:00 AM UTC`);
    console.log(`   📊 Covers: 85+ intelligence sources`);
    console.log(`   🎯 Discovers: Threat actors, victims, IoCs`);
    console.log(`   💾 Stores: All intelligence in Supabase database`);
    console.log(`   📈 Next Run: ${this.nextRun}\n`);
    
    // Keep process alive
    console.log('✅ Scheduler is running. Press Ctrl+C to stop.');
    
    // Optional: Run immediately for testing
    if (process.argv.includes('--run-now')) {
      console.log('🚀 Running immediate collection for testing...\n');
      await this.runScheduledCollection();
    }
    
    return task;
  }

  /**
   * Run the scheduled comprehensive intelligence collection
   */
  async runScheduledCollection() {
    if (this.isRunning) {
      logger.warn('Intelligence collection already running, skipping scheduled run');
      return;
    }
    
    this.isRunning = true;
    const startTime = new Date();
    
    try {
      await this.logSchedulerEvent('collection_started', { start_time: startTime });
      
      console.log('🔄 SCHEDULED INTELLIGENCE COLLECTION STARTING...');
      console.log(`⏰ Start Time: ${startTime.toISOString()}\n`);
      
      // Run the comprehensive intelligence orchestrator
      const orchestrator = new ComprehensiveIntelligenceOrchestrator();
      await orchestrator.runComprehensiveIntelligenceGathering();
      
      const endTime = new Date();
      const duration = endTime - startTime;
      
      await this.logSchedulerEvent('collection_completed', {
        start_time: startTime,
        end_time: endTime,
        duration_minutes: Math.round(duration / 1000 / 60),
        status: 'success'
      });
      
      console.log(`✅ Scheduled intelligence collection completed successfully`);
      console.log(`⏱️  Runtime: ${Math.round(duration / 1000 / 60)} minutes\n`);
      
      this.lastRun = endTime;
      this.calculateNextRun();
      
    } catch (error) {
      const endTime = new Date();
      
      await this.logSchedulerEvent('collection_failed', {
        start_time: startTime,
        end_time: endTime,
        error: error.message,
        stack: error.stack
      });
      
      logger.error('Scheduled intelligence collection failed:', error);
      
      // Don't crash the scheduler on individual failures
      console.error('❌ Scheduled collection failed, will retry next week');
      
    } finally {
      this.isRunning = false;
    }
  }

  /**
   * Calculate next run time
   */
  calculateNextRun() {
    const now = new Date();
    const nextMonday = new Date(now);
    
    // Calculate next Monday at 2 AM UTC
    const daysUntilMonday = (8 - now.getUTCDay()) % 7 || 7;
    nextMonday.setUTCDate(now.getUTCDate() + daysUntilMonday);
    nextMonday.setUTCHours(2, 0, 0, 0);
    
    // If it's Monday and before 2 AM, use today
    if (now.getUTCDay() === 1 && now.getUTCHours() < 2) {
      nextMonday.setUTCDate(now.getUTCDate());
    }
    
    this.nextRun = nextMonday.toISOString();
  }

  /**
   * Log scheduler events for monitoring and debugging
   */
  async logSchedulerEvent(event, data) {
    const logEntry = {
      timestamp: new Date().toISOString(),
      event,
      data,
      scheduler_version: '1.0.0'
    };
    
    // Log to file
    const logFile = path.join(this.schedulerConfig.logPath, 'scheduler.log');
    const logLine = JSON.stringify(logEntry) + '\n';
    await fs.appendFile(logFile, logLine);
    
    // Log to console
    logger.info(`Scheduler event: ${event}`, data);
  }

  /**
   * Get scheduler status
   */
  getStatus() {
    return {
      is_running: this.isRunning,
      last_run: this.lastRun,
      next_run: this.nextRun,
      cron_expression: this.schedulerConfig.cronExpression,
      timezone: this.schedulerConfig.timezone,
      max_runtime_hours: this.schedulerConfig.maxRuntime / 1000 / 60 / 60
    };
  }

  /**
   * Manual trigger for testing
   */
  async runManualCollection() {
    console.log('🔧 MANUAL INTELLIGENCE COLLECTION TRIGGERED...\n');
    await this.runScheduledCollection();
  }

  /**
   * Stop the scheduler
   */
  async stopScheduler() {
    await this.logSchedulerEvent('scheduler_stopped', {
      last_run: this.lastRun,
      was_running: this.isRunning
    });
    
    console.log('🛑 Weekly intelligence scheduler stopped');
  }
}

// CLI interface
async function main() {
  const scheduler = new WeeklyIntelligenceScheduler();
  
  // Handle process termination
  process.on('SIGINT', async () => {
    console.log('\n🛑 Shutting down scheduler...');
    await scheduler.stopScheduler();
    process.exit(0);
  });
  
  // Start the scheduler
  await scheduler.startScheduler();
  
  // Keep alive
  setInterval(() => {
    const status = scheduler.getStatus();
    console.log(`📊 Scheduler Status: Next run ${status.next_run}`);
  }, 60 * 60 * 1000); // Log status every hour
}

// Command line interface
if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    console.error('Fatal error in scheduler:', error);
    process.exit(1);
  });
}

export { WeeklyIntelligenceScheduler };