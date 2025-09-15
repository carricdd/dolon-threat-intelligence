# Contributing to Dolon Threat Intelligence Platform

Thank you for your interest in contributing to Dolon! This document provides guidelines for contributing to the project.

## Code of Conduct

Please note that this project follows a standard code of conduct. Be respectful and professional in all interactions.

## Development Setup

1. **Fork and Clone**
   ```bash
   git clone https://github.com/yourusername/dolon-threat-intelligence
   cd dolon-threat-intelligence
   ```

2. **Install Dependencies**
   ```bash
   npm install
   ```

3. **Environment Setup**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

4. **Run Tests**
   ```bash
   npm test
   npm run lint
   ```

## Types of Contributions

### 🔍 IoC Sources & Feeds
- Add new threat intelligence feeds
- Improve feed parsing and normalization
- Enhance IoC quality scoring
- Add support for new IoC types

### 📊 Export Formats
- Implement new export formats for security tools
- Optimize existing export performance
- Add format validation and error handling
- Support for additional SIEM platforms

### 🎯 Victim Tracking
- Enhance victim classification algorithms
- Add new breach notification sources
- Improve industry vertical analysis
- Expand threat actor profiling

### 📈 Analytics & Reporting
- Develop new analysis patterns
- Improve correlation algorithms
- Add report customization options
- Enhance visualization capabilities

### 🛠️ Infrastructure
- Performance optimizations
- Database scaling improvements
- API enhancements
- Security hardening

## Contribution Guidelines

### Adding New IoC Sources

1. **Research the Source**
   - Verify reliability and update frequency
   - Check terms of service and rate limits
   - Assess data quality and false positive rates

2. **Implementation**
   ```javascript
   // Add to src/ioc/collector.js feedSources
   'new_source_id': {
     name: 'Source Name',
     url: 'https://api.example.com/feed',
     type: 'json',
     fields: ['field1', 'field2'],
     interval: 3600000,
     enabled: true,
     reliability: 'high'
   }
   ```

3. **Add Parser Logic**
   - Implement source-specific parsing in `extractIoCsFromItem()`
   - Handle edge cases and malformed data
   - Add appropriate error handling

4. **Update Documentation**
   - Add source to `data/discovery/darknet-resources.md`
   - Update IoC hunting guide if relevant
   - Include example data format

### Adding Export Formats

1. **Research Tool Requirements**
   - Study target tool's expected format
   - Identify required fields and structure
   - Test with tool's import functionality

2. **Implementation**
   ```javascript
   // Add method to src/ioc/exporter.js
   async exportNewFormat(iocs, outputPath) {
     // Format conversion logic
     // File writing
     // Return format metadata
   }
   ```

3. **Integration**
   - Add format to CLI options
   - Update help documentation
   - Add format to README examples

### Code Standards

- **ES6+ Modules**: Use modern JavaScript syntax
- **Async/Await**: Prefer over Promises for readability
- **Error Handling**: Comprehensive try/catch with logging
- **Documentation**: JSDoc comments for all functions
- **Testing**: Unit tests for new functionality

### Testing Requirements

- **Unit Tests**: Test individual functions and modules
- **Integration Tests**: Test end-to-end workflows
- **Format Validation**: Test all export formats
- **Error Scenarios**: Test failure cases and recovery

### Pull Request Process

1. **Branch Naming**
   ```bash
   git checkout -b feature/add-shodan-feed
   git checkout -b fix/export-performance
   git checkout -b docs/update-hunting-guide
   ```

2. **Commit Messages**
   ```
   feat: add Shodan IoC feed integration
   fix: improve STIX export performance for large datasets
   docs: update threat hunting examples for Splunk
   test: add unit tests for victim tracking
   ```

3. **PR Description Template**
   ```markdown
   ## Description
   Brief description of changes

   ## Type of Change
   - [ ] New IoC source
   - [ ] Export format addition
   - [ ] Bug fix
   - [ ] Documentation update
   - [ ] Performance improvement

   ## Testing
   - [ ] Unit tests pass
   - [ ] Integration tests pass
   - [ ] Manual testing completed

   ## Documentation
   - [ ] README updated
   - [ ] API documentation updated
   - [ ] Comments added to code
   ```

## Specific Contribution Areas

### High-Priority Needs

1. **Government Sources**
   - Additional state AG notification feeds
   - International CERT advisories
   - Sector-specific intelligence sources

2. **Commercial Integration**
   - VirusTotal API enhancement
   - Shodan integration improvements
   - Additional sandbox analysis sources

3. **Export Format Support**
   - Microsoft Sentinel KQL queries
   - Suricata/Snort rules
   - FireEye HX IOCs
   - IBM QRadar reference sets

4. **Performance Optimization**
   - Database query optimization
   - Large dataset export streaming
   - Memory usage improvements
   - Concurrent processing enhancement

### Security Considerations

- **API Keys**: Never commit credentials
- **Rate Limiting**: Respect source rate limits
- **Data Validation**: Sanitize all external data
- **Access Control**: Follow principle of least privilege

### Documentation Standards

- **README Updates**: Keep installation and usage current
- **Code Comments**: Explain complex algorithms
- **API Documentation**: Document all public methods
- **Examples**: Provide working code samples

## Getting Help

- **Issues**: Check existing issues before creating new ones
- **Discussions**: Use GitHub Discussions for questions
- **Documentation**: Refer to docs/ directory
- **Code Review**: Request reviews from maintainers

## Recognition

Contributors will be recognized in:
- CONTRIBUTORS.md file
- Release notes for significant contributions
- GitHub contributor statistics

Thank you for helping make Dolon a better threat intelligence platform!