import fs from 'fs-extra';
import path from 'path';
import { Parser } from '@json2csv/plainjs';
import { logger } from '../utils/logger.js';

export class IoCExporter {
  constructor(config) {
    this.config = config;
    this.outputDir = 'data/iocs/exports';
  }

  async initialize() {
    await fs.ensureDir(this.outputDir);
    logger.info('IoC exporter initialized');
  }

  async exportForThreatHunting(iocs, format = 'json', filename = null) {
    const timestamp = new Date().toISOString().split('T')[0];
    const defaultFilename = `threat-hunting-iocs-${timestamp}`;
    const outputFile = filename || `${defaultFilename}.${format}`;
    const outputPath = path.join(this.outputDir, outputFile);

    switch (format.toLowerCase()) {
      case 'json':
        return await this.exportJSON(iocs, outputPath);
      case 'csv':
        return await this.exportCSV(iocs, outputPath);
      case 'stix':
        return await this.exportSTIX(iocs, outputPath);
      case 'yara':
        return await this.exportYARA(iocs, outputPath);
      case 'sigma':
        return await this.exportSigma(iocs, outputPath);
      case 'splunk':
        return await this.exportSplunk(iocs, outputPath);
      case 'elastic':
        return await this.exportElastic(iocs, outputPath);
      case 'misp':
        return await this.exportMISP(iocs, outputPath);
      case 'openioc':
        return await this.exportOpenIOC(iocs, outputPath);
      default:
        throw new Error(`Unsupported export format: ${format}`);
    }
  }

  async exportJSON(iocs, outputPath) {
    const exportData = {
      metadata: {
        export_date: new Date().toISOString(),
        total_iocs: iocs.length,
        format: 'json',
        source: 'Dolon Threat Intelligence Platform'
      },
      iocs: iocs.map(ioc => ({
        id: ioc.id,
        type: ioc.type,
        value: ioc.value,
        category: ioc.category,
        confidence: ioc.metadata.confidence,
        sources: ioc.metadata.sources,
        malware_family: ioc.metadata.malware_family || ioc.metadata.malware,
        first_seen: ioc.metadata.first_seen || ioc.metadata.created,
        last_seen: ioc.metadata.updated,
        metadata: ioc.metadata
      }))
    };

    await fs.writeJson(outputPath, exportData, { spaces: 2 });
    logger.info(`Exported ${iocs.length} IoCs to JSON: ${outputPath}`);
    
    return {
      format: 'json',
      path: outputPath,
      count: iocs.length
    };
  }

  async exportCSV(iocs, outputPath) {
    const csvData = iocs.map(ioc => ({
      id: ioc.id,
      type: ioc.type,
      value: ioc.value,
      category: ioc.category,
      confidence: ioc.metadata.confidence,
      malware_family: ioc.metadata.malware_family || ioc.metadata.malware || '',
      sources: (ioc.metadata.sources || []).join(';'),
      first_seen: ioc.metadata.first_seen || ioc.metadata.created,
      last_seen: ioc.metadata.updated,
      description: ioc.metadata.description || '',
      tags: ioc.metadata.tags ? ioc.metadata.tags.join(';') : ''
    }));

    const parser = new Parser();
    const csv = parser.parse(csvData);
    
    await fs.writeFile(outputPath, csv);
    logger.info(`Exported ${iocs.length} IoCs to CSV: ${outputPath}`);
    
    return {
      format: 'csv',
      path: outputPath,
      count: iocs.length
    };
  }

  async exportSTIX(iocs, outputPath) {
    const stixBundle = {
      type: 'bundle',
      id: `bundle--${this.generateUUID()}`,
      spec_version: '2.1',
      objects: []
    };

    // Add identity object
    const identity = {
      type: 'identity',
      id: `identity--${this.generateUUID()}`,
      created: new Date().toISOString(),
      modified: new Date().toISOString(),
      name: 'Dolon Threat Intelligence Platform',
      identity_class: 'system'
    };
    stixBundle.objects.push(identity);

    // Convert IoCs to STIX indicators
    for (const ioc of iocs) {
      const indicator = {
        type: 'indicator',
        id: `indicator--${this.generateUUID()}`,
        created: ioc.metadata.created,
        modified: ioc.metadata.updated,
        pattern: this.createSTIXPattern(ioc),
        labels: [ioc.category || 'malicious-activity'],
        valid_from: ioc.metadata.created,
        created_by_ref: identity.id
      };

      if (ioc.metadata.confidence) {
        indicator.confidence = this.mapConfidenceToNumber(ioc.metadata.confidence);
      }

      if (ioc.metadata.malware_family) {
        indicator.labels.push(`malware-family:${ioc.metadata.malware_family}`);
      }

      stixBundle.objects.push(indicator);
    }

    await fs.writeJson(outputPath, stixBundle, { spaces: 2 });
    logger.info(`Exported ${iocs.length} IoCs to STIX: ${outputPath}`);
    
    return {
      format: 'stix',
      path: outputPath,
      count: iocs.length
    };
  }

  async exportYARA(iocs, outputPath) {
    // Group file hashes by malware family for YARA rules
    const hashGroups = {};
    
    iocs.filter(ioc => ioc.type === 'hash').forEach(ioc => {
      const family = ioc.metadata.malware_family || ioc.metadata.malware || 'unknown';
      if (!hashGroups[family]) {
        hashGroups[family] = [];
      }
      hashGroups[family].push(ioc);
    });

    let yaraRules = '// YARA rules generated from Dolon Threat Intelligence\n';
    yaraRules += `// Generated: ${new Date().toISOString()}\n\n`;

    for (const [family, hashes] of Object.entries(hashGroups)) {
      const safeFamilyName = family.replace(/[^a-zA-Z0-9_]/g, '_');
      
      yaraRules += `rule ${safeFamilyName}_hashes {\n`;
      yaraRules += `    meta:\n`;
      yaraRules += `        description = "Hash-based detection for ${family}"\n`;
      yaraRules += `        family = "${family}"\n`;
      yaraRules += `        source = "Dolon Threat Intelligence"\n`;
      yaraRules += `        date = "${new Date().toISOString().split('T')[0]}"\n`;
      yaraRules += `    condition:\n`;
      
      const hashConditions = hashes.map(hash => {
        const hashType = this.detectHashType(hash.value);
        return `        ${hashType}(0) == "${hash.value}"`;
      }).join(' or\n');
      
      yaraRules += hashConditions + '\n';
      yaraRules += '}\n\n';
    }

    await fs.writeFile(outputPath, yaraRules);
    logger.info(`Exported YARA rules to: ${outputPath}`);
    
    return {
      format: 'yara',
      path: outputPath,
      count: Object.keys(hashGroups).length
    };
  }

  async exportSigma(iocs, outputPath) {
    const sigmaRules = [];

    // Group IoCs by type for different Sigma rules
    const ipIocs = iocs.filter(ioc => ioc.type === 'ip');
    const domainIocs = iocs.filter(ioc => ioc.type === 'domain');
    const hashIocs = iocs.filter(ioc => ioc.type === 'hash');

    // Network connection Sigma rule for IPs
    if (ipIocs.length > 0) {
      const ipRule = {
        title: 'Threat Intelligence IP Indicators',
        id: this.generateUUID(),
        description: 'Detects network connections to known malicious IP addresses',
        author: 'Dolon Threat Intelligence',
        date: new Date().toISOString().split('T')[0],
        logsource: {
          category: 'network_connection',
          product: 'any'
        },
        detection: {
          selection: {
            dst_ip: ipIocs.slice(0, 100).map(ioc => ioc.value) // Limit to avoid huge rules
          },
          condition: 'selection'
        },
        falsepositives: ['Unknown'],
        level: 'high',
        tags: ['attack.command_and_control']
      };
      sigmaRules.push(ipRule);
    }

    // DNS query Sigma rule for domains
    if (domainIocs.length > 0) {
      const domainRule = {
        title: 'Threat Intelligence Domain Indicators',
        id: this.generateUUID(),
        description: 'Detects DNS queries to known malicious domains',
        author: 'Dolon Threat Intelligence',
        date: new Date().toISOString().split('T')[0],
        logsource: {
          category: 'dns_query',
          product: 'any'
        },
        detection: {
          selection: {
            query: domainIocs.slice(0, 100).map(ioc => ioc.value)
          },
          condition: 'selection'
        },
        falsepositives: ['Unknown'],
        level: 'high',
        tags: ['attack.command_and_control']
      };
      sigmaRules.push(domainRule);
    }

    // File hash Sigma rule
    if (hashIocs.length > 0) {
      const hashRule = {
        title: 'Threat Intelligence Hash Indicators',
        id: this.generateUUID(),
        description: 'Detects files with known malicious hashes',
        author: 'Dolon Threat Intelligence',
        date: new Date().toISOString().split('T')[0],
        logsource: {
          category: 'file_event',
          product: 'any'
        },
        detection: {
          selection: {}
        },
        falsepositives: ['Unknown'],
        level: 'high',
        tags: ['attack.execution']
      };

      // Group hashes by type
      const md5Hashes = hashIocs.filter(h => h.value.length === 32).map(h => h.value);
      const sha1Hashes = hashIocs.filter(h => h.value.length === 40).map(h => h.value);
      const sha256Hashes = hashIocs.filter(h => h.value.length === 64).map(h => h.value);

      if (md5Hashes.length > 0) hashRule.detection.selection.md5 = md5Hashes.slice(0, 100);
      if (sha1Hashes.length > 0) hashRule.detection.selection.sha1 = sha1Hashes.slice(0, 100);
      if (sha256Hashes.length > 0) hashRule.detection.selection.sha256 = sha256Hashes.slice(0, 100);

      hashRule.detection.condition = Object.keys(hashRule.detection.selection).map(key => `selection`).join(' or ');
      sigmaRules.push(hashRule);
    }

    const yamlContent = sigmaRules.map(rule => 
      `---\n${this.objectToYAML(rule)}\n`
    ).join('\n');

    await fs.writeFile(outputPath, yamlContent);
    logger.info(`Exported ${sigmaRules.length} Sigma rules to: ${outputPath}`);
    
    return {
      format: 'sigma',
      path: outputPath,
      count: sigmaRules.length
    };
  }

  async exportSplunk(iocs, outputPath) {
    let splunkSearches = '# Splunk searches generated from Dolon Threat Intelligence\n';
    splunkSearches += `# Generated: ${new Date().toISOString()}\n\n`;

    // IP-based search
    const ips = iocs.filter(ioc => ioc.type === 'ip').map(ioc => ioc.value);
    if (ips.length > 0) {
      splunkSearches += '# Threat Intel IP Indicators\n';
      splunkSearches += `index=* (src_ip IN (${ips.slice(0, 100).map(ip => `"${ip}"`).join(', ')}) OR dst_ip IN (${ips.slice(0, 100).map(ip => `"${ip}"`).join(', ')}))\n`;
      splunkSearches += '| table _time, src_ip, dst_ip, src_port, dst_port, action\n';
      splunkSearches += '| sort -_time\n\n';
    }

    // Domain-based search
    const domains = iocs.filter(ioc => ioc.type === 'domain').map(ioc => ioc.value);
    if (domains.length > 0) {
      splunkSearches += '# Threat Intel Domain Indicators\n';
      splunkSearches += `index=* (query IN (${domains.slice(0, 100).map(d => `"${d}"`).join(', ')}) OR domain IN (${domains.slice(0, 100).map(d => `"${d}"`).join(', ')}))\n`;
      splunkSearches += '| table _time, query, domain, src_ip, action\n';
      splunkSearches += '| sort -_time\n\n';
    }

    // Hash-based search
    const hashes = iocs.filter(ioc => ioc.type === 'hash').map(ioc => ioc.value);
    if (hashes.length > 0) {
      splunkSearches += '# Threat Intel Hash Indicators\n';
      splunkSearches += `index=* (md5 IN (${hashes.filter(h => h.length === 32).slice(0, 50).map(h => `"${h}"`).join(', ')}) OR sha1 IN (${hashes.filter(h => h.length === 40).slice(0, 50).map(h => `"${h}"`).join(', ')}) OR sha256 IN (${hashes.filter(h => h.length === 64).slice(0, 50).map(h => `"${h}"`).join(', ')}))\n`;
      splunkSearches += '| table _time, file_name, file_path, md5, sha1, sha256, process\n';
      splunkSearches += '| sort -_time\n\n';
    }

    await fs.writeFile(outputPath, splunkSearches);
    logger.info(`Exported Splunk searches to: ${outputPath}`);
    
    return {
      format: 'splunk',
      path: outputPath,
      count: 3 // Number of search categories
    };
  }

  async exportElastic(iocs, outputPath) {
    const queries = {
      description: 'Elasticsearch queries generated from Dolon Threat Intelligence',
      generated: new Date().toISOString(),
      queries: []
    };

    // IP-based query
    const ips = iocs.filter(ioc => ioc.type === 'ip').map(ioc => ioc.value);
    if (ips.length > 0) {
      queries.queries.push({
        name: 'Threat Intel IP Indicators',
        description: 'Search for network connections to known malicious IPs',
        query: {
          bool: {
            should: [
              { terms: { 'source.ip': ips.slice(0, 1000) } },
              { terms: { 'destination.ip': ips.slice(0, 1000) } },
              { terms: { 'client.ip': ips.slice(0, 1000) } },
              { terms: { 'server.ip': ips.slice(0, 1000) } }
            ]
          }
        }
      });
    }

    // Domain-based query
    const domains = iocs.filter(ioc => ioc.type === 'domain').map(ioc => ioc.value);
    if (domains.length > 0) {
      queries.queries.push({
        name: 'Threat Intel Domain Indicators',
        description: 'Search for DNS queries to known malicious domains',
        query: {
          bool: {
            should: [
              { terms: { 'dns.question.name': domains.slice(0, 1000) } },
              { terms: { 'destination.domain': domains.slice(0, 1000) } },
              { terms: { 'url.domain': domains.slice(0, 1000) } }
            ]
          }
        }
      });
    }

    // Hash-based query
    const hashes = iocs.filter(ioc => ioc.type === 'hash').map(ioc => ioc.value);
    if (hashes.length > 0) {
      queries.queries.push({
        name: 'Threat Intel Hash Indicators',
        description: 'Search for files with known malicious hashes',
        query: {
          bool: {
            should: [
              { terms: { 'file.hash.md5': hashes.filter(h => h.length === 32).slice(0, 500) } },
              { terms: { 'file.hash.sha1': hashes.filter(h => h.length === 40).slice(0, 500) } },
              { terms: { 'file.hash.sha256': hashes.filter(h => h.length === 64).slice(0, 500) } }
            ]
          }
        }
      });
    }

    await fs.writeJson(outputPath, queries, { spaces: 2 });
    logger.info(`Exported ${queries.queries.length} Elasticsearch queries to: ${outputPath}`);
    
    return {
      format: 'elastic',
      path: outputPath,
      count: queries.queries.length
    };
  }

  async exportMISP(iocs, outputPath) {
    const mispEvent = {
      Event: {
        id: 'temp-' + Date.now(),
        orgc_id: '1',
        org_id: '1',
        date: new Date().toISOString().split('T')[0],
        threat_level_id: '2',
        info: `Dolon Threat Intelligence IoCs - ${new Date().toISOString()}`,
        published: false,
        uuid: this.generateUUID(),
        attribute_count: iocs.length,
        analysis: '1',
        timestamp: Math.floor(Date.now() / 1000),
        distribution: '3',
        sharing_group_id: '0',
        Attribute: []
      }
    };

    // Convert IoCs to MISP attributes
    for (const ioc of iocs) {
      const attribute = {
        id: 'temp-' + Date.now() + Math.random(),
        type: this.mapToMISPType(ioc.type, ioc.value),
        category: this.mapToMISPCategory(ioc.category),
        value: ioc.value,
        comment: ioc.metadata.description || `Source: ${(ioc.metadata.sources || []).join(', ')}`,
        distribution: '5',
        timestamp: Math.floor(new Date(ioc.metadata.updated).getTime() / 1000),
        to_ids: true,
        uuid: this.generateUUID()
      };

      if (ioc.metadata.malware_family) {
        attribute.Tag = [{
          name: `malware:${ioc.metadata.malware_family}`
        }];
      }

      mispEvent.Event.Attribute.push(attribute);
    }

    await fs.writeJson(outputPath, mispEvent, { spaces: 2 });
    logger.info(`Exported ${iocs.length} IoCs to MISP format: ${outputPath}`);
    
    return {
      format: 'misp',
      path: outputPath,
      count: iocs.length
    };
  }

  async exportOpenIOC(iocs, outputPath) {
    // OpenIOC XML format - simplified implementation
    let xml = '<?xml version="1.0" encoding="UTF-8"?>\n';
    xml += '<ioc xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" id="' + this.generateUUID() + '" last-modified="' + new Date().toISOString() + '">\n';
    xml += '  <short_description>Dolon Threat Intelligence IoCs</short_description>\n';
    xml += '  <description>IoCs collected from Dolon Threat Intelligence Platform</description>\n';
    xml += '  <authored_by>Dolon Threat Intelligence</authored_by>\n';
    xml += '  <authored_date>' + new Date().toISOString() + '</authored_date>\n';
    xml += '  <definition>\n';
    xml += '    <Indicator operator="OR" id="' + this.generateUUID() + '">\n';

    for (const ioc of iocs) {
      const context = this.mapToOpenIOCContext(ioc.type);
      xml += '      <IndicatorItem id="' + this.generateUUID() + '" condition="is">\n';
      xml += '        <Context document="' + context.document + '" search="' + context.search + '" type="' + context.type + '"/>\n';
      xml += '        <Content type="string">' + this.escapeXML(ioc.value) + '</Content>\n';
      xml += '      </IndicatorItem>\n';
    }

    xml += '    </Indicator>\n';
    xml += '  </definition>\n';
    xml += '</ioc>\n';

    await fs.writeFile(outputPath, xml);
    logger.info(`Exported ${iocs.length} IoCs to OpenIOC format: ${outputPath}`);
    
    return {
      format: 'openioc',
      path: outputPath,
      count: iocs.length
    };
  }

  // Helper methods
  createSTIXPattern(ioc) {
    switch (ioc.type) {
      case 'ip':
        return `[ipv4-addr:value = '${ioc.value}']`;
      case 'domain':
        return `[domain-name:value = '${ioc.value}']`;
      case 'url':
        return `[url:value = '${ioc.value}']`;
      case 'hash':
        const hashType = this.detectHashType(ioc.value);
        return `[file:hashes.'${hashType.toUpperCase()}' = '${ioc.value}']`;
      case 'email':
        return `[email-addr:value = '${ioc.value}']`;
      default:
        return `[x-custom:value = '${ioc.value}']`;
    }
  }

  detectHashType(hash) {
    switch (hash.length) {
      case 32: return 'md5';
      case 40: return 'sha1';
      case 64: return 'sha256';
      default: return 'unknown';
    }
  }

  mapConfidenceToNumber(confidence) {
    switch (confidence) {
      case 'high': return 85;
      case 'medium': return 65;
      case 'low': return 35;
      default: return 50;
    }
  }

  mapToMISPType(iocType, value) {
    switch (iocType) {
      case 'ip': return 'ip-dst';
      case 'domain': return 'domain';
      case 'url': return 'url';
      case 'hash':
        switch (value.length) {
          case 32: return 'md5';
          case 40: return 'sha1';
          case 64: return 'sha256';
          default: return 'other';
        }
      case 'email': return 'email-dst';
      default: return 'other';
    }
  }

  mapToMISPCategory(category) {
    switch (category) {
      case 'c2_server':
      case 'c2_domain':
        return 'Network activity';
      case 'malicious_url':
      case 'malicious_domain':
        return 'Network activity';
      case 'md5':
      case 'sha1':
      case 'sha256':
        return 'Payload delivery';
      default:
        return 'Other';
    }
  }

  mapToOpenIOCContext(iocType) {
    switch (iocType) {
      case 'ip':
        return { document: 'NetworkItem', search: 'NetworkItem/RemoteIP', type: 'IP' };
      case 'domain':
        return { document: 'DnsEntryItem', search: 'DnsEntryItem/RecordName', type: 'string' };
      case 'hash':
        return { document: 'FileItem', search: 'FileItem/Md5sum', type: 'md5' };
      default:
        return { document: 'FileItem', search: 'FileItem/FullPath', type: 'string' };
    }
  }

  generateUUID() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
      const r = Math.random() * 16 | 0;
      const v = c == 'x' ? r : (r & 0x3 | 0x8);
      return v.toString(16);
    });
  }

  escapeXML(str) {
    return str.replace(/[<>&'"]/g, function(c) {
      switch (c) {
        case '<': return '&lt;';
        case '>': return '&gt;';
        case '&': return '&amp;';
        case '"': return '&quot;';
        case "'": return '&#39;';
      }
    });
  }

  objectToYAML(obj, indent = 0) {
    const spaces = ' '.repeat(indent);
    let yaml = '';
    
    for (const [key, value] of Object.entries(obj)) {
      if (Array.isArray(value)) {
        yaml += `${spaces}${key}:\n`;
        value.forEach(item => {
          if (typeof item === 'object') {
            yaml += `${spaces}  -\n`;
            yaml += this.objectToYAML(item, indent + 4);
          } else {
            yaml += `${spaces}  - ${item}\n`;
          }
        });
      } else if (typeof value === 'object' && value !== null) {
        yaml += `${spaces}${key}:\n`;
        yaml += this.objectToYAML(value, indent + 2);
      } else {
        yaml += `${spaces}${key}: ${value}\n`;
      }
    }
    
    return yaml;
  }
}