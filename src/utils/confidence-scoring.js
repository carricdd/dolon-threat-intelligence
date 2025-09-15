/**
 * Confidence Scoring System - Prevents test data and scores data quality
 * This addresses your core requirement: "No bullshit test data, real intelligence only"
 */

import { logger } from './logger.js';

export class ConfidenceScorer {
  constructor() {
    // Known high-quality sources with base confidence scores
    this.sourceReliability = {
      'cisa.gov': 95,
      'abuse.ch': 90,
      'ransomware.live': 85,
      'fbi.gov': 95,
      'us-cert.gov': 90,
      'ncsc.gov.uk': 90,
      'misp-project.org': 80,
      'spamhaus.org': 85,
      'team-cymru.com': 85,
      'virustotal.com': 80,
      'hybrid-analysis.com': 75,
      'otx.alienvault.com': 70
    };

    // Test data patterns (immediate rejection)
    this.testDataPatterns = [
      /test.*company/i,
      /example.*corp/i,
      /sample.*data/i,
      /demo.*victim/i,
      /fake.*breach/i,
      /lorem\s+ipsum/i,
      /john\.?doe/i,
      /jane\.?doe/i,
      /admin@test\./i,
      /user@example\./i,
      /\b(127\.0\.0\.1|localhost)\b/i,
      /\btest\.(com|org|net|gov)\b/i,
      /\bexample\.(com|org|net)\b/i,
      /\b(foo|bar|baz)\.com\b/i,
      /placeholder/i,
      /dummy.*data/i
    ];
  }

  /**
   * Main scoring method - returns scored data with confidence
   */
  scoreData(item, sourceUrl) {
    try {
      // Step 1: Check for test data (immediate rejection)
      if (this.isTestData(item)) {
        logger.warn('🚨 TEST DATA DETECTED - rejecting:', JSON.stringify(item).substring(0, 100));
        return { ...item, confidence_score: 0, is_test_data: true, rejection_reason: 'test_data_detected' };
      }

      // Step 2: Calculate base confidence from source
      const baseConfidence = this.getSourceConfidence(sourceUrl);

      // Step 3: Calculate final confidence score
      const finalScore = Math.min(100, Math.max(0, baseConfidence + 10));

      return {
        ...item,
        confidence_score: finalScore,
        is_test_data: false,
        scored_at: new Date().toISOString()
      };

    } catch (error) {
      logger.error('Confidence scoring failed:', error);
      return { ...item, confidence_score: 25, scoring_error: error.message };
    }
  }

  /**
   * Detect test data patterns
   */
  isTestData(item) {
    const itemString = JSON.stringify(item).toLowerCase();
    
    // Check all test data patterns
    for (const pattern of this.testDataPatterns) {
      if (pattern.test(itemString)) {
        logger.debug(`Test data pattern matched: ${pattern.source}`);
        return true;
      }
    }

    return false;
  }

  /**
   * Get confidence score for source URL
   */
  getSourceConfidence(sourceUrl) {
    if (!sourceUrl) return 30;

    // Extract domain
    const domain = this.extractDomain(sourceUrl);
    
    // Check known reliable sources
    for (const [trustedDomain, score] of Object.entries(this.sourceReliability)) {
      if (domain.includes(trustedDomain)) {
        return score;
      }
    }

    // Government domains get high confidence
    if (domain.endsWith('.gov') || domain.endsWith('.mil')) {
      return 85;
    }

    // HTTPS gets bonus
    const httpsBonus = sourceUrl.startsWith('https://') ? 10 : 0;

    // Default confidence for unknown sources
    return 50 + httpsBonus;
  }

  extractDomain(url) {
    try {
      return new URL(url).hostname.replace('www.', '');
    } catch {
      return url || 'unknown';
    }
  }
}

export default ConfidenceScorer;
