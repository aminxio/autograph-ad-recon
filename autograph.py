#!/usr/bin/env python3
r"""
  ___        _             _____                 _   
 / _ \      | |           /  __ \               | |  
/ /_\ \_   _| |_ ___ ______| /  \/ ___  _ __  ___| |_ 
|  _  | | | | __/ _ \______| |    / _ \| '_ \/ __| __|
| | | | |_| | || (_) |     | \__/\ (_) | | | \__ \ |_ 
\_| |_/\__,_|\__\___/       \____/\___/|_| |_|___/\__|
Lightweight AD Recon Visualization Tool
Created by Amine Ouagi | Supports CME Text Output
"""

import argparse
import json
import re
import time
from urllib.request import Request, urlopen

from graphviz import Digraph
import os
import sys

# Pendo server-side tracking configuration
# TODO: Set PENDO_TRACK_EVENT_SECRET environment variable with your Pendo integration key
# TODO: Set PENDO_DATA_HOST environment variable if using a custom data host
_PENDO_KEY = os.environ.get("PENDO_TRACK_EVENT_SECRET", "")
_PENDO_HOST = os.environ.get("PENDO_DATA_HOST", "https://data.pendo.io")


def pendo_track(event_name, properties=None):
    """Send a server-side Pendo Track Event. Silently no-ops on failure."""
    if not _PENDO_KEY:
        return
    try:
        body = json.dumps({
            "type": "track",
            "event": event_name,
            "visitorId": "system",
            "accountId": "system",
            "timestamp": int(time.time() * 1000),
            "properties": properties or {},
        }).encode("utf-8")
        req = Request(
            f"{_PENDO_HOST}/data/track",
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-pendo-integration-key": _PENDO_KEY,
            },
            method="POST",
        )
        urlopen(req, timeout=5)
    except Exception:
        pass


class AutoGraph:
    def __init__(self):
        # Initialize debug_info first!
        self.debug_info = {
            'hosts': 0,
            'sessions': 0,
            'shares': 0,
            'groups': 0,
            'lsa_data': 0
        }
        
        self.banner()
        self.args = self.parse_args()
        self.data = self.parse_cme_text()
        self.nodes = []
        self.edges = []
        self.risk_scores = {}
        self.colors = {
            'user': '#FF9AA2',
            'machine': '#B5EAD7',
            'share': '#FFDAC1',
            'group': '#C7CEEA',
            'domain': '#9A8C98',
            'permission': '#F0F0F0',
            'high_risk': '#FF6B6B',
            'med_risk': '#FFD166',
            'low_risk': '#06D6A0'
        }
        
    def banner(self):
        """Display colorful ASCII banner"""
        print("\033[1;36m")
        print(r"  ___        _             _____                 _   ")
        print(r" / _ \      | |           /  __ \               | |  ")
        print(r"/ /_\ \_   _| |_ ___ ______| /  \/ ___  _ __  ___| |_ ")
        print(r"|  _  | | | | __/ _ \______| |    / _ \| '_ \/ __| __|")
        print(r"| | | | |_| | || (_) |     | \__/\ (_) | | | \__ \ |_ ")
        print(r"\_| |_/\__,_|\__\___/       \____/\___/|_| |_|___/\__|")
        print("\033[1;35m")
        print("Lightweight AD Recon Visualization Tool")
        print("Supports CrackMapExec Text Output")
        print("Created by \033[1;33mAmine Ouagi\033[0m\n")
        
    def parse_args(self):
        """Parse command line arguments"""
        parser = argparse.ArgumentParser(description='AutoGraph: Lightweight AD Visualization')
        parser.add_argument('-i', '--input', required=True, help='CME text output file')
        parser.add_argument('-o', '--output', default='autograph', help='Output filename prefix')
        parser.add_argument('-f', '--format', choices=['png', 'svg', 'pdf'], default='png', 
                          help='Output format for Graphviz')
        parser.add_argument('-t', '--threshold', type=int, default=7,
                          help='Risk score threshold for highlighting (1-10)')
        parser.add_argument('-d', '--debug', action='store_true', help='Enable debug mode')
        return parser.parse_args()

    def parse_cme_text(self):
        """Parse CME text output into structured data"""
        hosts = {}
        current_ip = None
        current_host = {}
        sections = {
            'sessions': False,
            'shares': False,
            'lsa': False
        }
        
        try:
            with open(self.args.input, 'r') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"\033[1;31m[!] Error reading input file: {e}\033[0m")
            return []

        for line in lines:
            # Detect new host entry (more robust detection)
            if line.startswith('SMB') and len(line.split()) >= 3:
                parts = line.split()
                ip = parts[1]
                
                # Extract hostname if available
                hostname = parts[3] if len(parts) >= 4 else ip
                hostname = hostname.rstrip('$').strip()
                
                # Extract domain from host line
                domain_match = re.search(r'domain:(\S+)', line, re.IGNORECASE)
                domain = domain_match.group(1) if domain_match else None
                
                if ip not in hosts:
                    hosts[ip] = {
                        'ip': ip,
                        'hostname': hostname,
                        'sessions': [],
                        'shares': [],
                        'groups': [],
                        'domain': domain
                    }
                    self.debug_info['hosts'] += 1
                    if self.args.debug and domain:
                        print(f"[DEBUG] Found domain: {domain} for {ip}")
                    
                current_ip = ip
                current_host = hosts[ip]
                sections = {'sessions': False, 'shares': False, 'lsa': False}
                continue
                
            # Skip empty lines and irrelevant headers
            stripped = line.strip()
            if not stripped or stripped.startswith('[-]') or stripped.startswith('[*]'):
                continue
                
            # Detect section headers
            if '[+] Enumerated sessions' in stripped:
                sections['sessions'] = True
                sections['shares'] = False
                sections['lsa'] = False
                if self.args.debug:
                    print(f"[DEBUG] Found sessions section for {current_ip}")
                continue
                
            if '[+] Enumerated shares' in stripped:
                sections['shares'] = True
                sections['sessions'] = False
                sections['lsa'] = False
                if self.args.debug:
                    print(f"[DEBUG] Found shares section for {current_ip}")
                continue
                
            if '[+] Enumerated LSA secrets' in stripped or '[+] Dumping LSA secrets' in stripped:
                sections['lsa'] = True
                sections['sessions'] = False
                sections['shares'] = False
                if self.args.debug:
                    print(f"[DEBUG] Found LSA section for {current_ip}")
                self.debug_info['lsa_data'] += 1
                continue
                
            # Skip column headers
            if any(x in stripped for x in ['SessionID', 'Share ', '--------', 'Group ', 'Domain:']):
                continue
                
            # Process sessions
            if sections['sessions'] and current_ip:
                # Handle session lines like: "\\192.168.98.15           User:corpmngr"
                if stripped.startswith('\\\\') and 'User:' in stripped:
                    user_match = re.search(r'User:(\S+)', stripped)
                    if user_match:
                        username = user_match.group(1)
                        session_info = {
                            'userdomain': current_host.get('domain', 'UNKNOWN'),
                            'username': username,
                            'ip': 'unknown'
                        }
                        current_host['sessions'].append(session_info)
                        self.debug_info['sessions'] += 1
                        if self.args.debug:
                            print(f"[DEBUG] Session: {username} on {current_ip}")
                # Handle standard session format
                else:
                    session_data = re.split(r'\s{2,}', stripped)
                    if len(session_data) >= 3:
                        username = session_data[1].strip()
                        if username:
                            if '\\' in username:
                                domain, user = username.split('\\', 1)
                            else:
                                domain = current_host.get('domain', 'UNKNOWN')
                                user = username
                                
                            session_info = {
                                'userdomain': domain,
                                'username': user,
                                'ip': session_data[2].strip()
                            }
                            current_host['sessions'].append(session_info)
                            self.debug_info['sessions'] += 1
                            if self.args.debug:
                                print(f"[DEBUG] Session: {user}@{domain} on {current_ip}")
                continue
                
            # Process shares
            if sections['shares'] and current_ip:
                # Skip header lines
                if stripped.startswith('-----') or 'Permissions' in stripped:
                    continue
                    
                share_data = re.split(r'\s{2,}', stripped)
                if share_data and share_data[0]:
                    share_name = share_data[0].strip()
                    if not share_name:
                        continue
                        
                    permissions = 'UNKNOWN'
                    remark = ''
                    
                    if len(share_data) > 1:
                        permissions = share_data[1].strip()
                        
                    if len(share_data) > 2:
                        remark = ' '.join(share_data[2:]).strip()
                    
                    share_info = {
                        'name': share_name,
                        'access': permissions,
                        'remark': remark
                    }
                    current_host['shares'].append(share_info)
                    self.debug_info['shares'] += 1
                    if self.args.debug:
                        print(f"[DEBUG] Share: {share_name} on {current_ip} ({permissions})")
                continue
                
            # Process LSA data
            if sections['lsa'] and current_ip:
                # Domain detection
                if 'Domain:' in stripped:
                    domain_part = stripped.split('Domain:', 1)
                    if len(domain_part) > 1:
                        domain = domain_part[1].strip()
                        current_host['domain'] = domain
                        if self.args.debug:
                            print(f"[DEBUG] Domain: {domain} on {current_ip}")
                    continue
                    
                # Group detection
                if 'Group:' in stripped:
                    group_part = stripped.split('Group:', 1)
                    if len(group_part) > 1:
                        group = group_part[1].strip()
                        current_host['groups'].append({
                            'group': group,
                            'members': []
                        })
                        self.debug_info['groups'] += 1
                        if self.args.debug:
                            print(f"[DEBUG] Group: {group} on {current_ip}")
                    continue
                    
                # User detection
                if any(x in stripped for x in ['User:', 'Name:']) and '@' not in stripped:
                    user_part = stripped.split(':', 1)
                    if len(user_part) > 1:
                        user = user_part[1].strip()
                        # Remove status flags like "*disabled*"
                        if ' ' in user:
                            user = user.split()[0]
                        if current_host.get('groups'):
                            current_host['groups'][-1]['members'].append(user)
                            if self.args.debug:
                                group = current_host['groups'][-1]['group']
                                print(f"[DEBUG] Member: {user} in {group} on {current_ip}")
                    continue
        
        if self.args.debug:
            print("\n[DEBUG] Parsing Summary:")
            print(f"  Hosts found: {self.debug_info['hosts']}")
            print(f"  Sessions found: {self.debug_info['sessions']}")
            print(f"  Shares found: {self.debug_info['shares']}")
            print(f"  Groups found: {self.debug_info['groups']}")
            print(f"  LSA data found: {self.debug_info['lsa_data']}")
            print(f"  Total hosts processed: {len(hosts.values())}\n")
            
        return list(hosts.values())

    def extract_relationships(self):
        """Extract nodes and relationships from parsed data"""
        if not self.data:
            print("\033[1;33m[!] No host data available for relationship extraction\033[0m")
            return
            
        for entry in self.data:
            # Extract machine info
            machine = entry.get('hostname', entry['ip'])
            if not machine:
                continue
                
            self.add_node(machine, 'machine')
            
            # Add domain node if available
            domain = entry.get('domain')
            if domain:
                domain_node = f"DOMAIN:{domain}"
                self.add_node(domain_node, 'domain')
                self.add_edge(machine, domain_node, 'MemberOf')
            
            # Process sessions
            for session in entry.get('sessions', []):
                user = f"{session.get('userdomain', '')}\\{session['username']}".strip('\\')
                if user and user != '\\':
                    self.add_node(user, 'user')
                    self.add_edge(user, machine, 'Session')
                    if domain:
                        self.add_edge(user, domain_node, 'MemberOf')
            
            # Process shares
            for share in entry.get('shares', []):
                share_name = f"{machine}\\{share['name']}"
                self.add_node(share_name, 'share')
                self.add_edge(machine, share_name, 'Share')
                
                # Extract share permissions
                if 'access' in share:
                    perm_node = f"PERM:{share['access']}"
                    self.add_node(perm_node, 'permission')
                    self.add_edge(share_name, perm_node, 'HasPermission')
            
            # Process groups
            for group in entry.get('groups', []):
                group_name = f"GROUP:{group['group']}"
                self.add_node(group_name, 'group')
                if domain:
                    self.add_edge(group_name, domain_node, 'MemberOf')
                
                for member in group.get('members', []):
                    if member:
                        self.add_node(member, 'user')
                        self.add_edge(member, group_name, 'MemberOf')
    
    def add_node(self, node_id, node_type):
        """Add node with deduplication"""
        if node_id and node_id not in [n['id'] for n in self.nodes]:
            self.nodes.append({'id': node_id, 'type': node_type})
            self.calculate_risk(node_id, node_type)
    
    def add_edge(self, source, target, label):
        """Add relationship edge"""
        if source and target:
            self.edges.append({
                'source': source, 
                'target': target, 
                'label': label
            })
    
    def calculate_risk(self, node_id, node_type):
        """Calculate risk score for nodes"""
        score = 1  # Base score
        
        # Higher risk for administrative elements
        admin_keywords = ['admin', 'adm', 'domain', 'dc', 'controller', 'sysvol', 'netlogon']
        write_access = ['write', 'full', 'change', 'modify', 'all']
        
        if any(kw in node_id.lower() for kw in admin_keywords):
            score += 3
        if any(kw in node_id.lower() for kw in write_access):
            score += 2
        if node_type == 'user' and ('$' in node_id or 'svc' in node_id.lower()):
            score += 2  # Service accounts
        if node_type == 'group' and 'admin' in node_id.lower():
            score += 3
        if node_type == 'permission' and any(kw in node_id.lower() for kw in write_access):
            score += 4
            
        self.risk_scores[node_id] = min(score, 10)
    
    def generate_graph(self):
        """Generate Graphviz visualization"""
        if not self.nodes:
            print("\033[1;33m[!] No nodes to visualize\033[0m")
            return
            
        graph = Digraph('AutoGraph', format=self.args.format)
        graph.attr(rankdir='LR', bgcolor='#2D3047', fontcolor='white')
        
        # Create nodes with styling
        for node in self.nodes:
            node_id = node['id']
            node_type = node['type']
            risk = self.risk_scores.get(node_id, 1)
            
            # Determine node color based on risk
            if risk >= self.args.threshold:
                fill = self.colors['high_risk']
            elif risk >= self.args.threshold - 3:
                fill = self.colors['med_risk']
            else:
                fill = self.colors.get(node_type, '#FFFFFF')
            
            graph.node(
                node_id,
                fillcolor=fill,
                style='filled,rounded',
                shape='box' if node_type in ['machine', 'share'] else 'ellipse',
                color='#1A1B26',
                fontcolor='#1A1B26',
                fontname='Helvetica'
            )
        
        # Create edges with styling
        for edge in self.edges:
            graph.edge(
                edge['source'],
                edge['target'],
                label=edge['label'],
                color='#A9B1D6',
                fontcolor='#A9B1D6',
                fontsize='10',
                fontname='Helvetica'
            )
        
        # Save output
        output_file = f"{self.args.output}.{self.args.format}"
        graph.render(filename=self.args.output, cleanup=True)
        print(f"\033[1;32m[+] Graph generated: {output_file}\033[0m")
        high_risk_nodes = sum(
            1 for n in self.nodes
            if self.risk_scores.get(n["id"], 1) >= self.args.threshold
        )
        pendo_track("graph_visualization_generated", {
            "output_file": output_file,
            "output_format": self.args.format,
            "nodes_rendered": len(self.nodes),
            "edges_rendered": len(self.edges),
            "high_risk_nodes_highlighted": high_risk_nodes,
        })
        
        # Generate HTML report
        self.generate_html_report()
    
    def generate_html_report(self):
        """Generate interactive HTML report with Mermaid.js"""
        try:
            mermaid_code = self.generate_mermaid_code()
        except Exception as e:
            print(f"\033[1;31m[!] Error generating Mermaid code: {e}\033[0m")
            mermaid_code = "graph LR\n    A[Error] --> B[Check Debug Output]"
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>AutoGraph Report</title>
            <script src="https://cdn.jsdelivr.net/npm/mermaid@10.6.1/dist/mermaid.min.js"></script>
            <style>
                body {{ 
                    background-color: #2D3047; 
                    color: #E0E0E0;
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                }}
                .header {{ 
                    background: linear-gradient(135deg, #6A11CB 0%, #2575FC 100%);
                    padding: 20px;
                    text-align: center;
                    border-radius: 8px;
                    margin-bottom: 20px;
                }}
                .container {{ 
                    width: 90%; 
                    margin: 0 auto; 
                    padding: 20px;
                }}
                #graph {{ 
                    background-color: #3D405B; 
                    padding: 20px; 
                    border-radius: 8px; 
                    box-shadow: 0 4px 6px rgba(0,0,0,0.1);
                    overflow: auto;
                }}
                .legend {{
                    display: flex;
                    justify-content: center;
                    flex-wrap: wrap;
                    margin: 20px 0;
                }}
                .legend-item {{
                    display: flex;
                    align-items: center;
                    margin: 0 15px;
                }}
                .legend-color {{
                    width: 20px;
                    height: 20px;
                    margin-right: 5px;
                    border-radius: 4px;
                }}
                .risk-table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 20px;
                }}
                .risk-table th, .risk-table td {{
                    border: 1px solid #4A4E69;
                    padding: 8px;
                    text-align: left;
                }}
                .risk-table th {{
                    background-color: #4A4E69;
                }}
                .high-risk {{ background-color: {self.colors['high_risk']} !important; }}
                .med-risk {{ background-color: {self.colors['med_risk']} !important; }}
                .debug-info {{
                    background-color: #4A4E69;
                    padding: 15px;
                    border-radius: 8px;
                    margin-top: 20px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>AutoGraph Report</h1>
                    <p>Generated from CrackMapExec Text Output | Created by Amine Ouagi</p>
                </div>
                
                <div class="legend">
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['user']}"></div>
                        <span>User Accounts</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['machine']}"></div>
                        <span>Machines</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['share']}"></div>
                        <span>Shares</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['group']}"></div>
                        <span>Groups</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['domain']}"></div>
                        <span>Domain</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['permission']}"></div>
                        <span>Permissions</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: {self.colors['high_risk']}"></div>
                        <span>High Risk ({self.args.threshold}+)</span>
                    </div>
                </div>
                
                <div id="graph"></div>
                
                <div class="debug-info">
                    <h3>Parsing Statistics</h3>
                    <p>Hosts: {self.debug_info['hosts']} | Sessions: {self.debug_info['sessions']} | Shares: {self.debug_info['shares']}</p>
                    <p>Groups: {self.debug_info['groups']} | LSA Data: {self.debug_info['lsa_data']}</p>
                    <p>Nodes: {len(self.nodes)} | Relationships: {len(self.edges)}</p>
                </div>
                
                <h2>Risk Analysis</h2>
                <table class="risk-table">
                    <tr>
                        <th>Node</th>
                        <th>Type</th>
                        <th>Risk Score</th>
                        <th>Critical Connections</th>
                    </tr>
                    {self.generate_risk_table()}
                </table>
            </div>
            
            <script>
                mermaid.initialize({{
                    startOnLoad: true,
                    theme: 'dark',
                    securityLevel: 'loose',
                    flowchart: {{ 
                        useMaxWidth: false,
                        htmlLabels: true 
                    }}
                }});
                
                const graphDefinition = `{mermaid_code}`;
                
                try {{
                    document.getElementById('graph').innerHTML = '<div class="mermaid">' + graphDefinition + '</div>';
                    mermaid.init(undefined, document.getElementById('graph'));
                }} catch (e) {{
                    console.error('Mermaid rendering error:', e);
                    document.getElementById('graph').innerHTML = '<div class="error"><h3>Diagram Error</h3><p>' + e.message + '</p><pre>' + graphDefinition + '</pre></div>';
                }}
            </script>
        </body>
        </html>
        """
        
        html_file = f"{self.args.output}_report.html"
        try:
            with open(html_file, 'w') as f:
                f.write(html_content)
            print(f"\033[1;32m[+] HTML report generated: {html_file}\033[0m")
            high_risk_entries = sum(
                1 for s in self.risk_scores.values()
                if s >= self.args.threshold
            )
            pendo_track("html_report_generated", {
                "output_file": html_file,
                "nodes_in_report": len(self.nodes),
                "edges_in_report": len(self.edges),
                "risk_table_rows": len(self.nodes),
                "risk_threshold": self.args.threshold,
                "high_risk_entries_count": high_risk_entries,
            })
        except Exception as e:
            print(f"\033[1;31m[!] Error writing HTML report: {e}\033[0m")
    
    def generate_mermaid_code(self):
        """Generate Mermaid.js code for HTML report"""
        if not self.nodes and not self.edges:
            return "graph LR\n    A[No Data] --> B[Check CME Output]"
            
        mermaid_lines = []
        
        # Add style definitions
        mermaid_lines.append("classDef user fill:#FF9AA2,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef machine fill:#B5EAD7,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef share fill:#FFDAC1,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef group fill:#C7CEEA,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef domain fill:#9A8C98,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef permission fill:#F0F0F0,stroke:#1A1B26,color:#1A1B26")
        mermaid_lines.append("classDef highRisk fill:#FF6B6B,stroke:#1A1B26,color:#1A1B26,stroke-width:2px")
        
        # Add nodes
        for node in self.nodes:
            node_id = self.sanitize_id(node['id'])
            node_type = node['type']
            risk = self.risk_scores.get(node['id'], 1)
            
            # Add styling classes
            classes = [node_type]
            if risk >= self.args.threshold:
                classes.append('highRisk')
                
            mermaid_lines.append(f"{node_id}(\"{node['id']}\"):::{','.join(classes)}")
        
        # Add edges
        for edge in self.edges:
            source = self.sanitize_id(edge['source'])
            target = self.sanitize_id(edge['target'])
            label = edge['label'].replace('"', "'")  # Avoid quote issues
            mermaid_lines.append(f"{source} -- \"{label}\" --> {target}")
        
        return 'graph LR\n    ' + '\n    '.join(mermaid_lines)
    
    def generate_risk_table(self):
        """Generate HTML for risk analysis table"""
        if not self.nodes:
            return "<tr><td colspan='4'>No nodes found</td></tr>"
            
        table_rows = []
        sorted_nodes = sorted(self.nodes, 
                             key=lambda x: self.risk_scores.get(x['id'], 1), 
                             reverse=True)
        
        for node in sorted_nodes:
            node_id = node['id']
            risk_score = self.risk_scores.get(node_id, 1)
            connections = [e for e in self.edges 
                         if e['source'] == node_id or e['target'] == node_id]
            
            # Highlight high-risk rows
            risk_class = "high-risk" if risk_score >= self.args.threshold else ""
            if not risk_class and risk_score >= self.args.threshold - 2:
                risk_class = "med-risk"
                
            # Create connection list
            connected_nodes = set()
            for e in connections:
                if e['source'] == node_id:
                    connected_nodes.add(e['target'])
                else:
                    connected_nodes.add(e['source'])
            
            # Take up to 3 connections
            connection_list = ', '.join(list(connected_nodes)[:3])
            if len(connected_nodes) > 3:
                connection_list += '...'
            
            table_rows.append(f"""
            <tr class="{risk_class}">
                <td>{node_id}</td>
                <td>{node['type'].capitalize()}</td>
                <td>{risk_score}/10</td>
                <td>{connection_list}</td>
            </tr>
            """)
        
        return '\n'.join(table_rows) if table_rows else "<tr><td colspan='4'>No relationships found</td></tr>"
    
    def sanitize_id(self, text):
        """Sanitize identifiers for Mermaid.js"""
        # Mermaid requires IDs to start with a letter
        sanitized = re.sub(r'[^a-zA-Z0-9]', '_', text)
        if sanitized and sanitized[0].isdigit():
            sanitized = f"ID_{sanitized}"
        return sanitized
    
    def run(self):
        """Execute AutoGraph workflow"""
        if not self.data:
            print("\033[1;31m[!] No valid data found in input file\033[0m")
            return
            
        print(f"\033[1;32m[+] Parsed {len(self.data)} hosts from input file\033[0m")
        pendo_track("cme_data_imported", {
            "input_file": os.path.basename(self.args.input),
            "hosts_parsed": len(self.data),
            "sessions_found": self.debug_info["sessions"],
            "shares_found": self.debug_info["shares"],
            "groups_found": self.debug_info["groups"],
            "lsa_data_found": self.debug_info["lsa_data"],
        })
        self.extract_relationships()
        print(f"\033[1;32m[+] Extracted {len(self.nodes)} nodes and {len(self.edges)} relationships\033[0m")

        node_type_counts = {}
        for node in self.nodes:
            t = node["type"]
            node_type_counts[t] = node_type_counts.get(t, 0) + 1
        pendo_track("ad_relationships_extracted", {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "user_nodes_count": node_type_counts.get("user", 0),
            "machine_nodes_count": node_type_counts.get("machine", 0),
            "share_nodes_count": node_type_counts.get("share", 0),
            "group_nodes_count": node_type_counts.get("group", 0),
            "domain_nodes_count": node_type_counts.get("domain", 0),
            "permission_nodes_count": node_type_counts.get("permission", 0),
        })

        high_risk = sum(1 for s in self.risk_scores.values() if s >= self.args.threshold)
        med_risk = sum(1 for s in self.risk_scores.values() if self.args.threshold - 3 <= s < self.args.threshold)
        low_risk = sum(1 for s in self.risk_scores.values() if s < self.args.threshold - 3)
        pendo_track("risk_assessment_completed", {
            "total_nodes_scored": len(self.risk_scores),
            "high_risk_count": high_risk,
            "medium_risk_count": med_risk,
            "low_risk_count": low_risk,
            "max_risk_score": max(self.risk_scores.values()) if self.risk_scores else 0,
            "avg_risk_score": round(sum(self.risk_scores.values()) / len(self.risk_scores), 2) if self.risk_scores else 0,
            "risk_threshold": self.args.threshold,
        })
        
        if self.args.debug:
            print("\n[DEBUG] Extracted Nodes:")
            for node in self.nodes:
                print(f"  - {node['id']} ({node['type']})")
                
            print("\n[DEBUG] Extracted Relationships:")
            for edge in self.edges:
                print(f"  - {edge['source']} --{edge['label']}--> {edge['target']}")
        
        self.generate_graph()

if __name__ == "__main__":
    tool = AutoGraph()
    tool.run()
