"""
pytest 共享配置与 Fixture
"""

import sys
import os
from pathlib import Path

# 确保项目根目录在导入路径中
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))