#!/usr/bin/env node
/**
 * Research System Test Script
 * Quick verification that all components can be imported and initialized
 */

import { ResearchSystem } from './index.js';
import { GitHubMiner } from './github-miner.js';
import { WebCrawler } from './web-crawler.js';
import { ApiTester } from './api-tester.js';
import { SourceQualityRater } from './source-quality-rater.js';
import { NewsMonitor } from './news-monitor.js';
import { researchConfig, validateConfig } from './config.js';

async function testSystemComponents() {
    console.log('🧪 Testing Dolon Research System Components...\n');
    
    const testResults = {
        passed: 0,
        failed: 0,
        tests: []
    };

    function addTest(name, success, error = null) {
        testResults.tests.push({ name, success, error });
        if (success) {
            testResults.passed++;
            console.log(`✅ ${name}`);
        } else {
            testResults.failed++;
            console.log(`❌ ${name}: ${error}`);
        }
    }

    // Test 1: Configuration validation
    try {
        const validation = validateConfig();
        addTest('Configuration validation', validation.valid, validation.errors.join(', '));
    } catch (error) {
        addTest('Configuration validation', false, error.message);
    }

    // Test 2: GitHub Miner initialization
    try {
        const githubMiner = new GitHubMiner();
        addTest('GitHub Miner initialization', true);
    } catch (error) {
        addTest('GitHub Miner initialization', false, error.message);
    }

    // Test 3: Web Crawler initialization  
    try {
        const webCrawler = new WebCrawler();
        addTest('Web Crawler initialization', true);
    } catch (error) {
        addTest('Web Crawler initialization', false, error.message);
    }

    // Test 4: News Monitor initialization
    try {
        const newsMonitor = new NewsMonitor();
        addTest('News Monitor initialization', true);
    } catch (error) {
        addTest('News Monitor initialization', false, error.message);
    }

    // Test 5: API Tester initialization
    try {
        const apiTester = new ApiTester();
        addTest('API Tester initialization', true);
    } catch (error) {
        addTest('API Tester initialization', false, error.message);
    }

    // Test 6: Source Quality Rater initialization
    try {
        const sourceQualityRater = new SourceQualityRater();
        addTest('Source Quality Rater initialization', true);
    } catch (error) {
        addTest('Source Quality Rater initialization', false, error.message);
    }

    // Test 7: Research System initialization
    try {
        const researchSystem = new ResearchSystem({
            system: { outputPath: '/tmp/dolon-research-test' }
        });
        await researchSystem.initialize();
        addTest('Research System initialization', true);
    } catch (error) {
        addTest('Research System initialization', false, error.message);
    }

    // Test 8: Quality assessment functionality
    try {
        const rater = new SourceQualityRater();
        const testSource = {
            url: 'https://abuse.ch/threatfox/',
            name: 'ThreatFox',
            description: 'Threat intelligence sharing platform',
            discoveryAgent: 'test',
            confidence: 0.8
        };
        
        const assessment = await rater.assessSource(testSource);
        const hasScore = typeof assessment.score === 'number' && assessment.score >= 0;
        addTest('Quality assessment functionality', hasScore);
    } catch (error) {
        addTest('Quality assessment functionality', false, error.message);
    }

    // Test 9: Configuration merge functionality
    try {
        const customConfig = { system: { discoveryInterval: 12 * 60 * 60 * 1000 } };
        const { mergeConfig } = await import('./config.js');
        const merged = mergeConfig(customConfig);
        const hasCustomInterval = merged.system.discoveryInterval === 12 * 60 * 60 * 1000;
        addTest('Configuration merge functionality', hasCustomInterval);
    } catch (error) {
        addTest('Configuration merge functionality', false, error.message);
    }

    // Test 10: Environment variable detection
    try {
        const hasGithubToken = !!process.env.GITHUB_TOKEN;
        addTest('GitHub token environment variable', hasGithubToken, 
               hasGithubToken ? null : 'GITHUB_TOKEN not set (GitHub mining will be limited)');
    } catch (error) {
        addTest('GitHub token environment variable', false, error.message);
    }

    // Summary
    console.log('\n📊 Test Results Summary');
    console.log('========================');
    console.log(`✅ Passed: ${testResults.passed}`);
    console.log(`❌ Failed: ${testResults.failed}`);
    console.log(`📈 Success Rate: ${Math.round((testResults.passed / testResults.tests.length) * 100)}%`);

    if (testResults.failed === 0) {
        console.log('\n🎉 All tests passed! The Research System is ready to use.');
        console.log('\nNext steps:');
        console.log('1. Set GITHUB_TOKEN environment variable for full functionality');
        console.log('2. Run: npm run research:discover -- --help');
        console.log('3. Start with: npm run research:start');
    } else {
        console.log('\n⚠️  Some tests failed. Please review the errors above.');
        process.exit(1);
    }
}

// Test individual component functionality
async function testComponentFunctionality() {
    console.log('\n🔧 Testing Component Functionality...\n');

    // Test URL parsing and validation
    try {
        const webCrawler = new WebCrawler();
        const testUrl = 'https://abuse.ch/threatfox/';
        const domain = webCrawler.extractDomain(testUrl);
        console.log(`✅ URL parsing: ${domain}`);
    } catch (error) {
        console.log(`❌ URL parsing failed: ${error.message}`);
    }

    // Test quality scoring
    try {
        const rater = new SourceQualityRater();
        const testSource = {
            url: 'https://github.com/example/threat-intel-tool',
            name: 'Example Threat Intel Tool',
            description: 'A comprehensive threat intelligence analysis platform with API access',
            discoveryAgent: 'github',
            metadata: { stars: 150 }
        };
        
        const assessment = await rater.assessSource(testSource);
        console.log(`✅ Quality assessment: Score ${assessment.score}, Category ${assessment.category}`);
    } catch (error) {
        console.log(`❌ Quality assessment failed: ${error.message}`);
    }

    // Test API testing patterns
    try {
        const apiTester = new ApiTester();
        const patterns = apiTester.extractThreatIndicators('malware.exe hash: d41d8cd98f00b204e9800998ecf8427e IP: 192.168.1.1');
        console.log(`✅ Threat indicator extraction: Found ${patterns.hashes + patterns.ips} indicators`);
    } catch (error) {
        console.log(`❌ Threat indicator extraction failed: ${error.message}`);
    }
}

async function main() {
    try {
        await testSystemComponents();
        await testComponentFunctionality();
    } catch (error) {
        console.error('Test suite failed:', error);
        process.exit(1);
    }
}

// Run tests if script is executed directly
if (import.meta.url === `file://${process.argv[1]}`) {
    main();
}