#!/usr/bin/env node

/**
 * Test API Keys - Validates all configured API keys safely
 */

import { ApiKeyLoader } from '../src/utils/api-key-loader.js';
import { logger } from '../src/utils/logger.js';

async function testAllApiKeys() {
  console.log('🔐 Testing API Keys Configuration...\n');
  
  try {
    const keyLoader = new ApiKeyLoader();
    await keyLoader.loadKeys();
    
    const stats = keyLoader.getStatistics();
    
    console.log('📊 Configuration Summary:');
    console.log(`   Total Keys Found: ${stats.totalKeys}`);
    console.log(`   APIs Configured: ${stats.validKeys}/${Object.keys(stats.apis).length}\n`);
    
    // Test each configured API
    const testResults = [];
    
    for (const [apiName, status] of Object.entries(stats.apis)) {
      if (status === 'Available') {
        console.log(`🧪 Testing ${apiName}...`);
        
        try {
          const result = await keyLoader.testApiKey(apiName.toLowerCase().replace(/[^a-z]/g, ''));
          
          if (result.valid) {
            console.log(`   ✅ ${apiName}: Valid (HTTP ${result.status || 'OK'})`);
            testResults.push({ api: apiName, status: 'valid', result });
          } else {
            console.log(`   ❌ ${apiName}: ${result.error} (HTTP ${result.status || 'Unknown'})`);
            testResults.push({ api: apiName, status: 'invalid', result });
          }
        } catch (error) {
          console.log(`   ⚠️  ${apiName}: Test failed - ${error.message}`);
          testResults.push({ api: apiName, status: 'error', error: error.message });
        }
      } else {
        console.log(`   ⭕ ${apiName}: Not configured`);
        testResults.push({ api: apiName, status: 'missing' });
      }
    }
    
    // Summary report
    console.log('\\n📋 Test Results Summary:');
    const valid = testResults.filter(r => r.status === 'valid').length;
    const invalid = testResults.filter(r => r.status === 'invalid').length;
    const missing = testResults.filter(r => r.status === 'missing').length;
    const errors = testResults.filter(r => r.status === 'error').length;
    
    console.log(`   ✅ Valid APIs: ${valid}`);
    console.log(`   ❌ Invalid Keys: ${invalid}`);
    console.log(`   ⭕ Missing Keys: ${missing}`);
    console.log(`   ⚠️  Test Errors: ${errors}`);
    
    // Recommendations
    console.log('\\n🎯 Recommendations:');
    
    if (missing > 0) {
      console.log('   📝 Add missing API keys to API-KEYS-SECURE.md');
      console.log('   🔗 Sign up for free APIs first: VirusTotal, OTX, Hybrid Analysis');
    }
    
    if (invalid > 0) {
      console.log('   🔧 Check invalid API keys - they may be expired or incorrect');
    }
    
    if (valid > 0) {
      console.log(`   🚀 Ready to collect enhanced data with ${valid} working APIs!`);
    }
    
    if (valid === 0 && missing === Object.keys(stats.apis).length) {
      console.log('\\n⚠️  NO API KEYS CONFIGURED');
      console.log('   To get started:');
      console.log('   1. Edit API-KEYS-SECURE.md file');
      console.log('   2. Add your API keys (replace the placeholder values)');
      console.log('   3. Run this test again: npm run test-api-keys');
      console.log('   4. Run enhanced collection: npm run collect-with-keys');
    }
    
    return testResults;
    
  } catch (error) {
    console.error('❌ API key testing failed:', error.message);
    process.exit(1);
  }
}

// Run if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  testAllApiKeys()
    .then(results => {
      const validCount = results.filter(r => r.status === 'valid').length;
      process.exit(validCount > 0 ? 0 : 1);
    })
    .catch(error => {
      console.error('Fatal error:', error);
      process.exit(1);
    });
}

export { testAllApiKeys };