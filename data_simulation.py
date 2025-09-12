"""
Data Simulation Module for Anomalous Login Detection
Generates realistic login data with both normal and anomalous patterns
"""

import pandas as pd
import numpy as np
from faker import Faker
from datetime import datetime, timedelta
import random
from geopy.distance import geodesic
import json

class LoginDataSimulator:
    def __init__(self, seed=42):
        """Initialize the simulator with Faker and set random seeds"""
        self.fake = Faker()
        Faker.seed(seed)
        np.random.seed(seed)
        random.seed(seed)
        
        self.countries = {
            'US': (39.8283, -98.5795),  # Center of US
            'UK': (55.3781, -3.4359),   # Center of UK
            'Germany': (51.1657, 10.4515),
            'France': (46.2276, 2.2137),
            'Japan': (36.2048, 138.2529),
            'Australia': (-25.2744, 133.7751),
            'Canada': (56.1304, -106.3468),
            'Brazil': (-14.2350, -51.9253),
            'India': (20.5937, 78.9629),
            'China': (35.8617, 104.1954)
        }
        
        self.device_types = ['Desktop', 'Mobile', 'Tablet', 'Laptop']
        self.browsers = ['Chrome', 'Firefox', 'Safari', 'Edge']
        self.os_types = ['Windows', 'macOS', 'Linux', 'iOS', 'Android']
        
        self.user_profiles = self._create_user_profiles()
        
    def _create_user_profiles(self):
        """Create realistic user profiles with their typical behavior patterns"""
        profiles = {}
        
        for i in range(50):
            user_id = f"user_{i:03d}"
            
            primary_country = random.choice(list(self.countries.keys()))
            secondary_country = random.choice([c for c in self.countries.keys() if c != primary_country])
            
            typical_hours = sorted(random.sample(range(24), random.randint(3, 8)))
            
            preferred_devices = random.sample(self.device_types, random.randint(1, 3))
            
            profiles[user_id] = {
                'primary_country': primary_country,
                'secondary_country': secondary_country,
                'typical_hours': typical_hours,
                'preferred_devices': preferred_devices,
                'avg_logins_per_day': random.uniform(2, 8),
                'timezone_offset': random.randint(-12, 12)
            }
            
        return profiles
    
    def _generate_coordinates_in_country(self, country):
        """Generate random coordinates within a country's approximate boundaries"""
        center_lat, center_lon = self.countries[country]
        
        lat = center_lat + random.uniform(-5, 5)
        lon = center_lon + random.uniform(-5, 5)
        
        return lat, lon
    
    def _is_anomalous_login(self, user_id, hour, country, device_type, login_time):
        """Determine if a login should be marked as anomalous"""
        profile = self.user_profiles[user_id]
        
        is_odd_hour = hour not in profile['typical_hours']
        is_foreign_country = country not in [profile['primary_country'], profile['secondary_country']]
        is_new_device = device_type not in profile['preferred_devices']
        
        anomaly_score = sum([is_odd_hour, is_foreign_country, is_new_device])
        
        return anomaly_score >= 2 and random.random() < 0.2
    
    def generate_login_data(self, num_logins=1000, days_back=30):
        """Generate synthetic login data"""
        logins = []
        start_date = datetime.now() - timedelta(days=days_back)
        
        for _ in range(num_logins):
            user_id = random.choice(list(self.user_profiles.keys()))
            profile = self.user_profiles[user_id]
            
            random_days = random.uniform(0, days_back)
            random_hours = random.uniform(0, 24)
            login_time = start_date + timedelta(days=random_days, hours=random_hours)
            
            is_anomalous = self._is_anomalous_login(
                user_id, 
                login_time.hour, 
                profile['primary_country'], 
                random.choice(self.device_types),
                login_time
            )
            
            if is_anomalous:
                country = random.choice([c for c in self.countries.keys() 
                                      if c not in [profile['primary_country'], profile['secondary_country']]])
                device_type = random.choice([d for d in self.device_types 
                                          if d not in profile['preferred_devices']])
                login_time = login_time.replace(hour=random.choice([h for h in range(24) 
                                                                  if h not in profile['typical_hours']]))
            else:
                country = random.choices(
                    [profile['primary_country'], profile['secondary_country']],
                    weights=[0.8, 0.2]
                )[0]
                all_devices = profile['preferred_devices'] + [d for d in self.device_types 
                                                             if d not in profile['preferred_devices']]
                device_weights = [0.7] * len(profile['preferred_devices']) + [0.1] * (len(self.device_types) - len(profile['preferred_devices']))
                device_type = random.choices(all_devices, weights=device_weights)[0]
            
            lat, lon = self._generate_coordinates_in_country(country)
            
            ip_address = self.fake.ipv4()
            device_id = f"{device_type}_{self.fake.uuid4()[:8]}"
            browser = random.choice(self.browsers)
            os = random.choice(self.os_types)
            
            login_result = 'success' if random.random() < 0.95 else 'failed'
            
            session_duration = random.randint(300, 7200) if login_result == 'success' else 0
            
            login_record = {
                'user_id': user_id,
                'timestamp': login_time,
                'ip_address': ip_address,
                'country': country,
                'latitude': lat,
                'longitude': lon,
                'device_id': device_id,
                'device_type': device_type,
                'browser': browser,
                'os': os,
                'login_result': login_result,
                'session_duration': session_duration,
                'is_anomalous': is_anomalous
            }
            
            logins.append(login_record)
        
        logins.sort(key=lambda x: x['timestamp'])
        
        return pd.DataFrame(logins)
    
    def add_brute_force_attacks(self, df, num_attacks=20):
        """Add simulated brute force attacks to the dataset"""
        attacks = []
        
        for _ in range(num_attacks):
            user_id = random.choice(list(self.user_profiles.keys()))
            
            attack_time = datetime.now() - timedelta(hours=random.randint(1, 48))
            
            num_attempts = random.randint(5, 15)
            for i in range(num_attempts):
                attempt_time = attack_time + timedelta(minutes=random.randint(0, 30))
                
                country = random.choice(list(self.countries.keys()))
                lat, lon = self._generate_coordinates_in_country(country)
                
                attack_record = {
                    'user_id': user_id,
                    'timestamp': attempt_time,
                    'ip_address': self.fake.ipv4(),
                    'country': country,
                    'latitude': lat,
                    'longitude': lon,
                    'device_id': f"Unknown_{self.fake.uuid4()[:8]}",
                    'device_type': random.choice(self.device_types),
                    'browser': random.choice(self.browsers),
                    'os': random.choice(self.os_types),
                    'login_result': 'failed',
                    'session_duration': 0,
                    'is_anomalous': True
                }
                
                attacks.append(attack_record)
        
        attack_df = pd.DataFrame(attacks)
        combined_df = pd.concat([df, attack_df], ignore_index=True)
        combined_df = combined_df.sort_values('timestamp').reset_index(drop=True)
        
        return combined_df

def main():
    """Generate and save sample data"""
    print("Generating synthetic login data...")
    
    simulator = LoginDataSimulator()
    
    df = simulator.generate_login_data(num_logins=2000, days_back=30)
    
    df = simulator.add_brute_force_attacks(df, num_attacks=30)
    
    df.to_csv('login_data.csv', index=False)
    
    print(f"Generated {len(df)} login records")
    print(f"Anomalous logins: {df['is_anomalous'].sum()}")
    print(f"Failed logins: {(df['login_result'] == 'failed').sum()}")
    print("Data saved to 'login_data.csv'")
    
    print("\nSample data:")
    print(df.head(10))
    
    print("\nData Statistics:")
    print(f"Date range: {df['timestamp'].min()} to {df['timestamp'].max()}")
    print(f"Unique users: {df['user_id'].nunique()}")
    print(f"Countries: {df['country'].nunique()}")
    print(f"Device types: {df['device_type'].nunique()}")

if __name__ == "__main__":
    main()
