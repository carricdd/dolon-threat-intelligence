import { jest } from '@jest/globals';
import fs from 'fs-extra';
import { IngestionEngine } from '../../src/ingestion/engine.js';
import { ConfigManager } from '../../src/config/manager.js';

describe('IngestionEngine', () => {
  let ingestionEngine;
  let mockConfig;

  beforeEach(() => {
    mockConfig = {
      get: jest.fn().mockReturnValue('test-resources')
    };
    ingestionEngine = new IngestionEngine(mockConfig);
  });

  describe('extractThreatIntelligence', () => {
    test('should extract breach data from markdown', () => {
      const markdown = `# Breach Report\n\nData breach occurred at company XYZ.\n\n## Indicators\nIP: 192.168.1.1`;
      
      const result = ingestionEngine.extractThreatIntelligence(markdown);
      
      expect(result).toBeDefined();
      expect(result.breaches).toHaveLength(1);
    });

    test('should categorize threat data correctly', () => {
      const data = { breach: 'test breach', actor: 'test actor' };
      
      const categories = ingestionEngine.categorizeData(data);
      
      expect(categories).toContain('breaches');
      expect(categories).toContain('actors');
    });
  });

  describe('processMarkdown', () => {
    test('should process markdown files correctly', async () => {
      const mockContent = '# Threat Report\nThis is a test report.';
      jest.spyOn(fs, 'readFile').mockResolvedValue(mockContent);
      
      const result = await ingestionEngine.processMarkdown('/test/file.md');
      
      expect(result.type).toBe('markdown');
      expect(result.originalContent).toBe(mockContent);
      expect(result.threatData).toBeDefined();
    });
  });
});