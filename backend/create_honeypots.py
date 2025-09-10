#!/usr/bin/env python3
"""
Honeypot Creation Script for Hidden Hydra
Creates realistic decoy files to attract and detect ransomware
"""

import os
import random
import string
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict


class HoneypotCreator:
    """Creates and manages honeypot files"""
    
    def __init__(self, base_dirs: List[str] = None):
        self.base_dirs = base_dirs or [
            r'C:\honeypots\finance',
            r'C:\honeypots\database', 
            r'C:\honeypots\personal',
            r'C:\honeypots\backup'
        ]
        
        # Attractive file templates for ransomware
        self.file_templates = {
            'finance': [
                'Passwords.txt', 'Banking_Info.xlsx', 'Credit_Cards.csv',
                'Financial_Report_2024.pdf', 'Investment_Portfolio.xlsx',
                'Tax_Documents_2024.pdf', 'Salary_Information.docx',
                'Bitcoin_Wallet.dat', 'Company_Accounts.xlsx'
            ],
            'database': [
                'Customer_Database.sql', 'Employee_Records.db',
                'Sales_Data.mdb', 'Inventory_System.sqlite',
                'User_Credentials.db', 'Payment_Records.sql',
                'Analytics_Database.db'
            ],
            'personal': [
                'Family_Photos.zip', 'Personal_Documents.rar',
                'Medical_Records.pdf', 'Insurance_Papers.docx',
                'Legal_Documents.pdf', 'Identity_Documents.pdf',
                'Private_Photos.zip', 'Personal_Videos.rar'
            ],
            'backup': [
                'System_Backup_2024.zip', 'Database_Backup.sql',
                'Full_System_Image.vhd', 'User_Data_Backup.tar',
                'Configuration_Backup.xml', 'Email_Archive.pst',
                'Project_Files_Backup.7z'
            ]
        }
        
        # Realistic content generators
        self.content_generators = {
            '.txt': self._generate_text_content,
            '.csv': self._generate_csv_content,
            '.xml': self._generate_xml_content,
            '.sql': self._generate_sql_content,
            '.json': self._generate_json_content
        }
    
    def create_all_honeypots(self):
        """Create all honeypot files and directories"""
        total_created = 0
        
        for directory in self.base_dirs:
            dir_path = Path(directory)
            
            # Create directory if it doesn't exist
            dir_path.mkdir(parents=True, exist_ok=True, mode=0o755)
            
            # Determine directory type
            dir_type = self._get_directory_type(str(dir_path))
            
            # Create honeypot files for this directory
            created_count = self._create_directory_honeypots(dir_path, dir_type)
            total_created += created_count
            
            print(f"Created {created_count} honeypot files in {directory}")
        
        # Create honeypot registry
        self._create_honeypot_registry()
        
        print(f"\n✓ Total honeypot files created: {total_created}")
        print("✓ Honeypot registry created")
        return total_created
    
    def _get_directory_type(self, directory: str) -> str:
        """Determine directory type from path"""
        directory_lower = directory.lower()
        
        if 'finance' in directory_lower:
            return 'finance'
        elif 'database' in directory_lower:
            return 'database'
        elif 'personal' in directory_lower:
            return 'personal'
        elif 'backup' in directory_lower:
            return 'backup'
        else:
            return 'finance'  # Default
    
    def _create_directory_honeypots(self, dir_path: Path, dir_type: str) -> int:
        """Create honeypot files for a specific directory"""
        templates = self.file_templates.get(dir_type, self.file_templates['finance'])
        created_count = 0
        
        # Create 5-8 files per directory
        num_files = random.randint(5, 8)
        selected_templates = random.sample(templates, min(num_files, len(templates)))
        
        for template in selected_templates:
            file_path = dir_path / template
            
            try:
                # Generate appropriate content based on file extension
                content = self._generate_file_content(template, dir_type)
                
                # Write file
                with open(file_path, 'wb') as f:
                    f.write(content)
                
                # Set realistic file permissions
                os.chmod(str(file_path), 0o644)
                
                created_count += 1
                
            except Exception as e:
                print(f"Warning: Could not create {file_path}: {str(e)}")
        
        return created_count
    
    def _generate_file_content(self, filename: str, dir_type: str) -> bytes:
        """Generate realistic content for honeypot files"""
        extension = Path(filename).suffix.lower()
        
        # Use specific generator if available
        if extension in self.content_generators:
            return self.content_generators[extension](filename, dir_type)
        
        # Generate binary content for other file types
        return self._generate_binary_content(filename, dir_type)
    
    def _generate_text_content(self, filename: str, dir_type: str) -> bytes:
        """Generate realistic text content"""
        content_templates = {
            'finance': [
                "CONFIDENTIAL - FINANCIAL INFORMATION\n",
                "Account Numbers: 1234-5678-9012-3456\n",
                "PIN: 1234\n",
                "Online Banking Password: SecurePass123\n",
                "Credit Limit: $50,000\n",
                "Available Balance: $23,456.78\n"
            ],
            'database': [
                "Database Connection Strings\n",
                "Server=192.168.1.100;Database=Production;\n",
                "Username=admin;Password=DatabasePass2024;\n",
                "Backup Location: \\\\backup-server\\daily\n"
            ],
            'personal': [
                "PERSONAL INFORMATION - KEEP SECURE\n",
                "SSN: 123-45-6789\n",
                "Driver's License: DL123456789\n",
                "Passport: P123456789\n",
                "Emergency Contact: Jane Doe - 555-0123\n"
            ]
        }
        
        base_content = content_templates.get(dir_type, content_templates['finance'])
        
        # Add some random data to make it look realistic
        additional_lines = []
        for _ in range(random.randint(10, 20)):
            line = ''.join(random.choices(string.ascii_letters + string.digits + ' -_', k=random.randint(20, 80)))
            additional_lines.append(line + '\n')
        
        full_content = ''.join(base_content) + ''.join(additional_lines)
        return full_content.encode('utf-8')
    
    def _generate_csv_content(self, filename: str, dir_type: str) -> bytes:
        """Generate CSV content"""
        if 'credit' in filename.lower():
            headers = "Name,Card_Number,Expiry,CVV,Limit\n"
            rows = []
            for i in range(random.randint(50, 100)):
                row = f"User{i},4532-{random.randint(1000,9999)}-{random.randint(1000,9999)}-{random.randint(1000,9999)},{random.randint(1,12)}/{random.randint(24,29)},{random.randint(100,999)},{random.randint(5000,50000)}\n"
                rows.append(row)
        else:
            headers = "ID,Name,Email,Department,Salary\n"
            rows = []
            for i in range(random.randint(100, 500)):
                row = f"{i},Employee{i},emp{i}@company.com,IT,{random.randint(50000,150000)}\n"
                rows.append(row)
        
        content = headers + ''.join(rows)
        return content.encode('utf-8')
    
    def _generate_xml_content(self, filename: str, dir_type: str) -> bytes:
        """Generate XML configuration content"""
        xml_template = f'''<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <database>
        <server>192.168.1.100</server>
        <port>5432</port>
        <username>admin</username>
        <password>ConfigPass2024</password>
        <database>production_db</database>
    </database>
    <security>
        <encryption_key>AES256-{random.randint(100000,999999)}</encryption_key>
        <api_secret>secret_key_{random.randint(100000,999999)}</api_secret>
    </security>
    <created>{datetime.now().isoformat()}</created>
</configuration>'''
        return xml_template.encode('utf-8')
    
    def _generate_sql_content(self, filename: str, dir_type: str) -> bytes:
        """Generate SQL dump content"""
        sql_template = f'''-- Database Backup Generated {datetime.now()}
-- CONFIDENTIAL - PRODUCTION DATABASE

USE production_database;

CREATE TABLE users (
    id INT PRIMARY KEY,
    username VARCHAR(50),
    password_hash VARCHAR(255),
    email VARCHAR(100),
    created_date DATETIME
);

INSERT INTO users VALUES 
(1, 'admin', 'hash123456', 'admin@company.com', NOW()),
(2, 'manager', 'hash789012', 'manager@company.com', NOW());

CREATE TABLE financial_records (
    id INT PRIMARY KEY,
    account_number VARCHAR(20),
    balance DECIMAL(10,2),
    last_updated DATETIME
);

-- End of backup
'''
        
        # Add random data
        for i in range(random.randint(20, 50)):
            sql_template += f"INSERT INTO users VALUES ({i+3}, 'user{i}', 'hash{random.randint(100000,999999)}', 'user{i}@company.com', NOW());\n"
        
        return sql_template.encode('utf-8')
    
    def _generate_json_content(self, filename: str, dir_type: str) -> bytes:
        """Generate JSON configuration content"""
        json_data = {
            "application": "Production System",
            "version": "2.1.4",
            "database": {
                "host": "192.168.1.100",
                "port": 5432,
                "username": "admin",
                "password": f"JsonPass{random.randint(1000,9999)}",
                "ssl": True
            },
            "api_keys": {
                "external_service": f"sk_live_{random.randint(100000000,999999999)}",
                "payment_processor": f"pk_live_{random.randint(100000000,999999999)}"
            },
            "encryption": {
                "algorithm": "AES-256-GCM",
                "key": f"{''.join(random.choices(string.ascii_letters + string.digits, k=32))}"
            },
            "created": datetime.now().isoformat()
        }
        
        return json.dumps(json_data, indent=2).encode('utf-8')
    
    def _generate_binary_content(self, filename: str, dir_type: str) -> bytes:
        """Generate binary content for other file types"""
        extension = Path(filename).suffix.lower()
        
        if extension in ['.zip', '.rar', '.7z']:
            # Create fake archive header
            content = b'PK\x03\x04' + b'\x00' * 26  # ZIP file header
            content += b'Fake archive content - ' + filename.encode('utf-8')
            content += os.urandom(random.randint(1024, 10240))  # Random data
            
        elif extension in ['.pdf']:
            # Create fake PDF header
            content = b'%PDF-1.4\n'
            content += b'1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n'
            content += b'Fake PDF content - ' + filename.encode('utf-8')
            content += os.urandom(random.randint(2048, 20480))
            
        elif extension in ['.xlsx', '.docx', '.pptx']:
            # Office documents are ZIP-based
            content = b'PK\x03\x04' + b'\x00' * 26
            content += b'[Content_Types].xml'
            content += os.urandom(random.randint(5120, 51200))
            
        else:
            # Generic binary content
            content = b'CONFIDENTIAL FILE: ' + filename.encode('utf-8') + b'\n'
            content += os.urandom(random.randint(1024, 51200))
        
        return content
    
    def _create_honeypot_registry(self):
        """Create registry of all honeypot files for monitoring"""
        registry = {
            'created': datetime.now().isoformat(),
            'directories': {},
            'total_files': 0
        }
        
        for directory in self.base_dirs:
            dir_path = Path(directory)
            if dir_path.exists():
                files = []
                for file_path in dir_path.iterdir():
                    if file_path.is_file():
                        file_info = {
                            'name': file_path.name,
                            'size': file_path.stat().st_size,
                            'created': datetime.fromtimestamp(file_path.stat().st_ctime).isoformat(),
                            'hash': self._calculate_file_hash(str(file_path))
                        }
                        files.append(file_info)
                
                registry['directories'][str(directory)] = {
                    'file_count': len(files),
                    'files': files
                }
                registry['total_files'] += len(files)
        
        # Save registry
        registry_path = Path('C:/HiddenHydra/honeypot_registry.json')
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(registry_path, 'w', encoding='utf-8') as f:
            json.dump(registry, f, indent=2)
        
        print(f"Registry saved to: {registry_path}")
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of file for integrity checking"""
        import hashlib
        
        try:
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256()
                while chunk := f.read(8192):
                    file_hash.update(chunk)
                return file_hash.hexdigest()
        except Exception:
            return "error"


# Main execution
if __name__ == "__main__":
    print("Hidden Hydra - Honeypot Creator")
    print("=" * 40)
    
    try:
        creator = HoneypotCreator()
        total_files = creator.create_all_honeypots()
        
        print("\n✓ Honeypot creation completed successfully!")
        print(f"✓ Created {total_files} decoy files")
        print("✓ Files are ready to attract ransomware attacks")
        print("\nIMPORTANT: These files will be monitored for unauthorized access.")
        
    except Exception as e:
        print(f"\n✗ Error creating honeypots: {str(e)}")
        exit(1)