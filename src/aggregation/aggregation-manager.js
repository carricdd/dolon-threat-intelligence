import { MultiSourceAggregator } from './multi-source-aggregator.js';
import cron from 'node-cron';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class AggregationManager {
  constructor() {
    this.aggregator = new MultiSourceAggregator();
    this.isRunning = false;
    this.scheduledTasks = new Map();
    this.lastRun = null;
    this.runHistory = [];
    this.config = this.loadConfig();
    
    this.ensureDirectories();
  }

  async initialize() {
    console.log('🔄 Initializing Aggregation Manager...');
    
    const success = await this.aggregator.initialize();
    if (!success) {
      throw new Error('Failed to initialize multi-source aggregator');
    }

    this.loadRunHistory();
    this.scheduleAggregationTasks();
    
    console.log('✅ Aggregation Manager initialized');
    return true;
  }

  loadConfig() {
    const defaultConfig = {
      scheduling: {
        enabled: true,
        timezone: 'UTC',
        daily_run: '02:00',
        weekly_run: '02:00 Sunday',
        sources: {
          high_frequency: ['ransomware_blog', 'threatpost', 'bleeping_computer'],
          medium_frequency: ['cisa_advisories'],
          low_frequency: ['have_i_been_pwned'],
          on_demand: ['local_json_feeds']
        }
      },
      aggregation: {
        batch_size: 1000,
        concurrent_sources: 3,
        retry_attempts: 3,
        retry_delay: 30000, // 30 seconds
        timeout: 300000 // 5 minutes
      },
      storage: {
        keep_raw_data: true,
        archive_after_days: 30,
        max_history_entries: 100
      }
    };

    const configPath = join(__dirname, '../../config/aggregation-config.json');
    
    if (existsSync(configPath)) {
      try {
        const userConfig = JSON.parse(readFileSync(configPath, 'utf8'));
        return { ...defaultConfig, ...userConfig };
      } catch (error) {
        console.warn('⚠️ Could not load aggregation config, using defaults');
        return defaultConfig;
      }
    }

    // Save default config
    writeFileSync(configPath, JSON.stringify(defaultConfig, null, 2));
    return defaultConfig;
  }

  ensureDirectories() {
    const dirs = [
      join(__dirname, '../../config'),
      join(__dirname, '../../data/raw'),
      join(__dirname, '../../data/processed'),
      join(__dirname, '../../logs'),
      join(__dirname, '../../reports')
    ];

    dirs.forEach(dir => {
      if (!existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
    });
  }

  loadRunHistory() {
    const historyPath = join(__dirname, '../../data/aggregation-history.json');
    
    if (existsSync(historyPath)) {
      try {
        const history = JSON.parse(readFileSync(historyPath, 'utf8'));
        this.runHistory = history.runs || [];
        this.lastRun = history.lastRun || null;
      } catch (error) {
        console.warn('⚠️ Could not load run history');
        this.runHistory = [];
      }
    }
  }

  saveRunHistory() {
    const historyPath = join(__dirname, '../../data/aggregation-history.json');
    
    // Keep only the last N entries
    if (this.runHistory.length > this.config.storage.max_history_entries) {
      this.runHistory = this.runHistory.slice(-this.config.storage.max_history_entries);
    }

    const historyData = {
      lastRun: this.lastRun,
      runs: this.runHistory,
      updated: new Date().toISOString()
    };

    writeFileSync(historyPath, JSON.stringify(historyData, null, 2));
  }

  scheduleAggregationTasks() {
    if (!this.config.scheduling.enabled) {
      console.log('📅 Scheduling disabled in config');
      return;
    }

    // Daily aggregation for high-frequency sources
    const dailyTask = cron.schedule(
      `0 ${this.config.scheduling.daily_run.split(':').join(' ')} * * *`,
      () => this.runDailyAggregation(),
      {
        scheduled: false,
        timezone: this.config.scheduling.timezone
      }
    );

    // Weekly deep aggregation
    const weeklyTask = cron.schedule(
      `0 ${this.config.scheduling.weekly_run.split(':')[0]} ${this.config.scheduling.weekly_run.split(':')[1]} * * 0`,
      () => this.runWeeklyAggregation(),
      {
        scheduled: false,
        timezone: this.config.scheduling.timezone
      }
    );

    this.scheduledTasks.set('daily', dailyTask);
    this.scheduledTasks.set('weekly', weeklyTask);

    dailyTask.start();
    weeklyTask.start();

    console.log('⏰ Aggregation tasks scheduled:');
    console.log(`  Daily: ${this.config.scheduling.daily_run}`);
    console.log(`  Weekly: ${this.config.scheduling.weekly_run}`);
  }

  async runDailyAggregation() {
    if (this.isRunning) {
      console.log('⚠️ Aggregation already running, skipping daily run');
      return;
    }

    console.log('🌅 Starting daily aggregation...');
    
    const sources = this.config.scheduling.sources.high_frequency.concat(
      this.config.scheduling.sources.medium_frequency
    );

    return await this.runAggregation('daily', sources);
  }

  async runWeeklyAggregation() {
    if (this.isRunning) {
      console.log('⚠️ Aggregation already running, skipping weekly run');
      return;
    }

    console.log('📅 Starting weekly aggregation...');
    
    const sources = Object.values(this.config.scheduling.sources).flat();
    return await this.runAggregation('weekly', sources);
  }

  async runManualAggregation(sourcesFilter = null) {
    if (this.isRunning) {
      throw new Error('Aggregation already running');
    }

    console.log('🎯 Starting manual aggregation...');
    
    const sources = sourcesFilter || Object.values(this.config.scheduling.sources).flat();
    return await this.runAggregation('manual', sources);
  }

  async runAggregation(type, sourcesToRun = null) {
    const runId = `${type}_${Date.now()}`;
    const startTime = new Date();

    this.isRunning = true;
    
    const runRecord = {
      id: runId,
      type,
      startTime: startTime.toISOString(),
      endTime: null,
      status: 'running',
      sources: sourcesToRun,
      results: null,
      errors: [],
      duration: null
    };

    this.runHistory.push(runRecord);
    console.log(`🚀 Starting aggregation run: ${runId}`);

    try {
      // Enable only the specified sources
      if (sourcesToRun) {
        this.configureSourcesForRun(sourcesToRun);
      }

      // Run the aggregation
      const results = await this.aggregator.aggregateFromAllSources();
      
      const endTime = new Date();
      const duration = endTime.getTime() - startTime.getTime();

      // Update run record
      runRecord.endTime = endTime.toISOString();
      runRecord.status = results.errors.length > 0 ? 'completed_with_errors' : 'completed';
      runRecord.results = results;
      runRecord.errors = results.errors;
      runRecord.duration = duration;

      this.lastRun = runRecord;
      this.saveRunHistory();

      // Generate report
      await this.generateAggregationReport(runRecord);

      console.log(`✅ Aggregation run completed: ${runId}`);
      console.log(`📊 Duration: ${Math.round(duration / 1000)}s`);
      console.log(`📈 Results: ${results.new_records} new records from ${results.sources_processed} sources`);

      if (results.errors.length > 0) {
        console.log(`⚠️ Errors encountered: ${results.errors.length}`);
        results.errors.forEach(error => {
          console.log(`  - ${error.source}: ${error.error}`);
        });
      }

      return runRecord;

    } catch (error) {
      const endTime = new Date();
      const duration = endTime.getTime() - startTime.getTime();

      runRecord.endTime = endTime.toISOString();
      runRecord.status = 'failed';
      runRecord.errors = [{ source: 'system', error: error.message }];
      runRecord.duration = duration;

      this.saveRunHistory();

      console.error(`❌ Aggregation run failed: ${runId}`, error.message);
      throw error;

    } finally {
      this.isRunning = false;
    }
  }

  configureSourcesForRun(sourcesToRun) {
    // Temporarily disable sources not in the run list
    for (const [sourceId, source] of this.aggregator.sources) {
      const shouldRun = sourcesToRun.includes(sourceId);
      source.enabled = shouldRun;
    }
  }

  async generateAggregationReport(runRecord) {
    const report = {
      run: runRecord,
      timestamp: new Date().toISOString(),
      system: {
        version: '1.0.0',
        node_version: process.version,
        platform: process.platform
      },
      statistics: await this.aggregator.getAggregationStatistics(),
      recommendations: this.generateRecommendations(runRecord)
    };

    // Save detailed report
    const reportPath = join(__dirname, `../../reports/aggregation-${runRecord.id}.json`);
    writeFileSync(reportPath, JSON.stringify(report, null, 2));

    // Save summary for dashboard
    const summaryPath = join(__dirname, '../../reports/latest-aggregation-summary.json');
    const summary = {
      id: runRecord.id,
      type: runRecord.type,
      timestamp: runRecord.endTime,
      status: runRecord.status,
      duration: runRecord.duration,
      newRecords: runRecord.results?.new_records || 0,
      sourcesProcessed: runRecord.results?.sources_processed || 0,
      errors: runRecord.errors.length
    };
    writeFileSync(summaryPath, JSON.stringify(summary, null, 2));

    console.log(`📄 Aggregation report saved: ${reportPath}`);
  }

  generateRecommendations(runRecord) {
    const recommendations = [];

    // Check for failed sources
    if (runRecord.errors.length > 0) {
      recommendations.push({
        type: 'error_resolution',
        priority: 'high',
        message: `${runRecord.errors.length} sources failed. Review error logs and check connectivity.`,
        errors: runRecord.errors
      });
    }

    // Check run duration
    if (runRecord.duration > 600000) { // 10 minutes
      recommendations.push({
        type: 'performance',
        priority: 'medium',
        message: 'Aggregation run took longer than expected. Consider optimizing source configurations or increasing timeout values.',
        duration: runRecord.duration
      });
    }

    // Check data volume
    if (runRecord.results && runRecord.results.new_records === 0) {
      recommendations.push({
        type: 'data_quality',
        priority: 'low',
        message: 'No new records were found. This might be normal, but verify that sources are returning data.',
        sources_checked: runRecord.results.sources_processed
      });
    }

    return recommendations;
  }

  getStatus() {
    return {
      isRunning: this.isRunning,
      lastRun: this.lastRun,
      scheduledTasks: {
        daily: this.scheduledTasks.get('daily')?.getStatus?.() || 'scheduled',
        weekly: this.scheduledTasks.get('weekly')?.getStatus?.() || 'scheduled'
      },
      nextRuns: {
        daily: this.getNextCronRun('daily'),
        weekly: this.getNextCronRun('weekly')
      },
      configuration: {
        sourcesEnabled: this.getEnabledSources(),
        scheduling: this.config.scheduling
      },
      history: {
        totalRuns: this.runHistory.length,
        recentRuns: this.runHistory.slice(-5)
      }
    };
  }

  getEnabledSources() {
    return Array.from(this.aggregator.sources.entries())
      .filter(([id, source]) => source.enabled)
      .map(([id, source]) => ({ id, name: source.name, type: source.type }));
  }

  getNextCronRun(taskType) {
    const task = this.scheduledTasks.get(taskType);
    if (!task) return null;
    
    // This is a simplified calculation - in reality you'd use a cron parser
    const now = new Date();
    const tomorrow = new Date(now);
    tomorrow.setDate(tomorrow.getDate() + 1);
    tomorrow.setHours(2, 0, 0, 0);
    
    return taskType === 'daily' ? tomorrow.toISOString() : null;
  }

  async stopScheduledTasks() {
    console.log('🛑 Stopping scheduled aggregation tasks...');
    
    for (const [name, task] of this.scheduledTasks) {
      task.stop();
      console.log(`  Stopped: ${name}`);
    }
    
    this.scheduledTasks.clear();
  }

  async exportConfiguration() {
    const config = {
      manager: this.config,
      sources: Array.from(this.aggregator.sources.entries()).map(([id, source]) => ({
        id,
        name: source.name,
        url: source.url,
        type: source.type,
        frequency: source.frequency,
        enabled: source.enabled
      })),
      aggregationRules: Array.from(this.aggregator.aggregationRules.entries())
    };

    const configPath = join(__dirname, '../../config/full-aggregation-config.json');
    writeFileSync(configPath, JSON.stringify(config, null, 2));
    
    console.log(`⚙️ Configuration exported: ${configPath}`);
    return config;
  }
}

// CLI interface for manual execution
if (import.meta.url === `file://${process.argv[1]}`) {
  const manager = new AggregationManager();
  
  const command = process.argv[2] || 'run';
  const sourceFilter = process.argv[3] ? process.argv[3].split(',') : null;
  
  async function main() {
    try {
      await manager.initialize();
      
      switch (command) {
        case 'run':
          await manager.runManualAggregation(sourceFilter);
          break;
        case 'status':
          console.log(JSON.stringify(manager.getStatus(), null, 2));
          break;
        case 'config':
          await manager.exportConfiguration();
          break;
        default:
          console.log('Usage: node aggregation-manager.js [run|status|config] [source1,source2,...]');
      }
      
      process.exit(0);
    } catch (error) {
      console.error('❌ Aggregation Manager error:', error.message);
      process.exit(1);
    }
  }
  
  main();
}