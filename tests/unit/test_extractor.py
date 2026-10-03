import sys
import os
import clickhouse_connect

sys.path.insert(0, os.path.abspath('.'))
sys.path.insert(0, os.path.abspath('./app/feature_engineering'))

from argusprowl.feature_engineering.tls_flow_extractor import TLSFlowFeatureExtractor

class ClientWrapper:
    def __init__(self):
        self.client = clickhouse_connect.get_client(host='localhost', port=8123, database='argusprowl')
        
    def query(self, sql):
        res = self.client.query(sql)
        return [dict(zip(res.column_names, row)) for row in res.result_rows]

client = ClientWrapper()
extractor = TLSFlowFeatureExtractor()
df = extractor.extract_features_from_clickhouse(client, time_window_minutes=5)
print(df.to_markdown())
