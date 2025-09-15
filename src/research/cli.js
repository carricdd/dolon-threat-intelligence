#!/usr/bin/env node
/**
 * Research System CLI
 * Command-line interface for the threat intelligence source discovery system
 */

import { Command } from 'commander';
import { ResearchSystem } from './index.js';
import { researchConfig } from './config.js';
import winston from 'winston';
import path from 'path';

const program = new Command();

// Configure CLI logger
const logger = winston.createLogger({
    level: 'info',
    format: winston.format.combine(
        winston.format.colorize(),
        winston.format.simple()
    ),
    transports: [new winston.transports.Console()]
});

program
    .name('dolon-research')
    .description('Dolon Threat Intelligence Research System')
    .version('1.0.0');

// Start command
program
    .command('start')
    .description('Start the research system')
    .option('-c, --config <path>', 'Configuration file path')
    .option('--github-token <token>', 'GitHub API token')
    .option('--disable-github', 'Disable GitHub mining')
    .option('--disable-webcrawler', 'Disable web crawler')
    .option('--disable-newsmonitor', 'Disable news monitor')
    .option('--disable-apitester', 'Disable API tester')
    .option('-i, --interval <hours>', 'Discovery interval in hours', '24')
    .option('-o, --output <path>', 'Output directory path')
    .option('--min-confidence <score>', 'Minimum confidence score', '0.6')
    .action(async (options) => {
        try {
            logger.info('Starting Dolon Research System...');
            
            // Build configuration from options
            const config = {
                system: {
                    discoveryInterval: parseFloat(options.interval) * 60 * 60 * 1000,
                    minConfidenceScore: parseFloat(options.minConfidence),
                    outputPath: options.output || researchConfig.system.outputPath
                },
                github: {
                    enabled: !options.disableGithub,
                    apiToken: options.githubToken || process.env.GITHUB_TOKEN
                },
                webCrawler: {
                    enabled: !options.disableWebcrawler
                },
                newsMonitor: {
                    enabled: !options.disableNewsmonitor
                },
                apiTester: {
                    enabled: !options.disableApitester
                }
            };

            const researchSystem = new ResearchSystem(config);
            await researchSystem.initialize();
            await researchSystem.start();

        } catch (error) {
            logger.error('Failed to start research system:', error);
            process.exit(1);
        }
    });

// Discovery command (one-time run)
program
    .command('discover')
    .description('Run discovery once and exit')
    .option('-c, --config <path>', 'Configuration file path')
    .option('--github-token <token>', 'GitHub API token')
    .option('-a, --agent <agent>', 'Run specific agent only (github|webcrawler|newsmonitor)')
    .option('-f, --format <format>', 'Output format (json|csv)', 'json')
    .option('-o, --output <path>', 'Output file path')
    .action(async (options) => {
        try {
            logger.info('Running discovery...');
            
            const config = {
                github: {
                    apiToken: options.githubToken || process.env.GITHUB_TOKEN
                }
            };

            const researchSystem = new ResearchSystem(config);
            await researchSystem.initialize();

            // Run discovery once
            const sources = await researchSystem.discoveryAgent.runDiscoveryCycle();
            
            logger.info(`Discovery completed. Found ${sources?.length || 0} sources`);

            // Output results
            if (options.output) {
                const fs = await import('fs/promises');
                const outputData = options.format === 'csv' 
                    ? await convertToCSV(sources)
                    : JSON.stringify(sources, null, 2);
                    
                await fs.writeFile(options.output, outputData);
                logger.info(`Results saved to ${options.output}`);
            }

            process.exit(0);

        } catch (error) {
            logger.error('Discovery failed:', error);
            process.exit(1);
        }
    });

// Report command
program
    .command('report')
    .description('Generate research system report')
    .option('-t, --type <type>', 'Report type (system|sources|integration)', 'system')
    .option('-f, --format <format>', 'Output format (json|html)', 'json')
    .option('-o, --output <path>', 'Output file path')
    .option('--min-quality <score>', 'Minimum quality score filter', '0.0')
    .action(async (options) => {
        try {
            logger.info('Generating report...');

            const researchSystem = new ResearchSystem();
            await researchSystem.initialize();

            let report;
            switch (options.type) {
                case 'system':
                    report = await researchSystem.generateSystemReport();
                    break;
                case 'sources':
                    const sources = await researchSystem.getDiscoveredSources({
                        minQualityScore: parseFloat(options.minQuality)
                    });
                    report = {
                        generatedAt: new Date().toISOString(),
                        totalSources: sources.length,
                        sources: sources
                    };
                    break;
                case 'integration':
                    const integrationOpportunities = await researchSystem.identifyIntegrationOpportunities(
                        await researchSystem.getDiscoveredSources()
                    );
                    report = {
                        generatedAt: new Date().toISOString(),
                        integrationOpportunities: integrationOpportunities
                    };
                    break;
                default:
                    throw new Error(`Unknown report type: ${options.type}`);
            }

            // Output report
            if (options.output) {
                const fs = await import('fs/promises');
                const outputData = options.format === 'html'
                    ? generateHTMLReport(report)
                    : JSON.stringify(report, null, 2);
                    
                await fs.writeFile(options.output, outputData);
                logger.info(`Report saved to ${options.output}`);
            } else {
                console.log(JSON.stringify(report, null, 2));
            }

        } catch (error) {
            logger.error('Report generation failed:', error);
            process.exit(1);
        }
    });

// Integration command
program
    .command('integrate')
    .description('Integrate discovered sources with Dolon platform')
    .option('--dry-run', 'Show what would be integrated without actually doing it')
    .option('--min-quality <score>', 'Minimum quality score for integration', '0.7')
    .option('-c, --category <categories...>', 'Categories to integrate (api,database,tool,analysis)')
    .action(async (options) => {
        try {
            logger.info('Starting integration with Dolon platform...');

            const config = {
                integration: {
                    dolon: {
                        enabled: true,
                        minimumQualityScore: parseFloat(options.minQuality),
                        categoriesSupported: options.category || ['api', 'database', 'tool', 'analysis']
                    }
                }
            };

            const researchSystem = new ResearchSystem(config);
            await researchSystem.initialize();

            if (options.dryRun) {
                const sources = await researchSystem.getDiscoveredSources({
                    minQualityScore: parseFloat(options.minQuality)
                });

                const eligible = sources.filter(s => 
                    config.integration.dolon.categoriesSupported.includes(s.category)
                );

                logger.info(`DRY RUN: Would integrate ${eligible.length} sources`);
                eligible.forEach(source => {
                    console.log(`- ${source.url} (${source.category}, quality: ${source.qualityScore})`);
                });
            } else {
                const result = await researchSystem.integrateWithDolon();
                logger.info(`Integration completed: ${result.integrated} sources integrated`);
                
                if (result.errors.length > 0) {
                    logger.warn(`${result.errors.length} integration errors occurred`);
                    result.errors.forEach(error => {
                        logger.error(`- ${error.url}: ${error.error}`);
                    });
                }
            }

        } catch (error) {
            logger.error('Integration failed:', error);
            process.exit(1);
        }
    });

// Status command
program
    .command('status')
    .description('Show research system status')
    .action(async () => {
        try {
            const researchSystem = new ResearchSystem();
            await researchSystem.initialize();

            const stats = await researchSystem.getStatistics();
            const sources = await researchSystem.getDiscoveredSources();

            console.log('\n📊 Research System Status');
            console.log('========================');
            console.log(`Total Sources Discovered: ${sources.length}`);
            console.log(`High Quality Sources: ${sources.filter(s => s.qualityScore >= 0.8).length}`);
            console.log(`Sources by Agent:`);
            
            const byAgent = sources.reduce((acc, source) => {
                acc[source.discoveryAgent] = (acc[source.discoveryAgent] || 0) + 1;
                return acc;
            }, {});

            Object.entries(byAgent).forEach(([agent, count]) => {
                console.log(`  - ${agent}: ${count}`);
            });

            console.log(`Sources by Category:`);
            const byCategory = sources.reduce((acc, source) => {
                acc[source.category] = (acc[source.category] || 0) + 1;
                return acc;
            }, {});

            Object.entries(byCategory).forEach(([category, count]) => {
                console.log(`  - ${category}: ${count}`);
            });

        } catch (error) {
            logger.error('Failed to get status:', error);
            process.exit(1);
        }
    });

// List command
program
    .command('list')
    .description('List discovered sources')
    .option('--category <category>', 'Filter by category')
    .option('--agent <agent>', 'Filter by discovery agent')
    .option('--min-quality <score>', 'Minimum quality score', '0.0')
    .option('-f, --format <format>', 'Output format (table|json|csv)', 'table')
    .option('-l, --limit <number>', 'Limit number of results', '50')
    .action(async (options) => {
        try {
            const researchSystem = new ResearchSystem();
            await researchSystem.initialize();

            const filters = {
                minQualityScore: parseFloat(options.minQuality)
            };

            if (options.category) filters.category = options.category;
            if (options.agent) filters.agent = options.agent;

            const sources = await researchSystem.getDiscoveredSources(filters);
            const limitedSources = sources.slice(0, parseInt(options.limit));

            switch (options.format) {
                case 'table':
                    console.table(limitedSources.map(s => ({
                        URL: s.url.substring(0, 50),
                        Category: s.category,
                        Quality: s.qualityScore?.toFixed(2),
                        Agent: s.discoveryAgent,
                        Name: s.name?.substring(0, 30)
                    })));
                    break;
                case 'json':
                    console.log(JSON.stringify(limitedSources, null, 2));
                    break;
                case 'csv':
                    const csvData = await convertToCSV(limitedSources);
                    console.log(csvData);
                    break;
                default:
                    throw new Error(`Unknown format: ${options.format}`);
            }

        } catch (error) {
            logger.error('Failed to list sources:', error);
            process.exit(1);
        }
    });

// Helper functions
async function convertToCSV(sources) {
    const { Parser } = await import('@json2csv/plainjs');
    const fields = ['url', 'name', 'category', 'qualityScore', 'discoveryAgent', 'description'];
    const parser = new Parser({ fields });
    return parser.parse(sources);
}

function generateHTMLReport(report) {
    return `
<!DOCTYPE html>
<html>
<head>
    <title>Dolon Research System Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { background: #2c3e50; color: white; padding: 20px; margin-bottom: 30px; }
        .section { margin-bottom: 30px; }
        .stats { display: flex; gap: 20px; margin: 20px 0; }
        .stat-card { background: #ecf0f1; padding: 15px; border-radius: 5px; text-align: center; }
        table { border-collapse: collapse; width: 100%; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #34495e; color: white; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Dolon Research System Report</h1>
        <p>Generated: ${report.generatedAt}</p>
    </div>
    
    <div class="section">
        <h2>📊 Summary Statistics</h2>
        <div class="stats">
            <div class="stat-card">
                <h3>${report.discoveries?.total || 0}</h3>
                <p>Total Sources</p>
            </div>
            <div class="stat-card">
                <h3>${report.discoveries?.highQualitySources || 0}</h3>
                <p>High Quality</p>
            </div>
            <div class="stat-card">
                <h3>${report.discoveries?.readyForIntegration || 0}</h3>
                <p>Ready for Integration</p>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>🎯 Integration Opportunities</h2>
        <table>
            <tr><th>Category</th><th>Count</th><th>Avg Quality</th></tr>
            ${(report.integrationOpportunities || []).map(opp => 
                `<tr><td>${opp.category}</td><td>${opp.count}</td><td>${opp.averageQuality?.toFixed(2)}</td></tr>`
            ).join('')}
        </table>
    </div>

    <div class="section">
        <h2>💡 Recommendations</h2>
        <ul>
            ${(report.recommendations || []).map(rec => 
                `<li><strong>${rec.type}:</strong> ${rec.message}</li>`
            ).join('')}
        </ul>
    </div>
</body>
</html>
    `;
}

// Error handling
process.on('unhandledRejection', (reason, promise) => {
    logger.error('Unhandled Rejection at:', promise, 'reason:', reason);
    process.exit(1);
});

process.on('uncaughtException', (error) => {
    logger.error('Uncaught Exception:', error);
    process.exit(1);
});

program.parse();