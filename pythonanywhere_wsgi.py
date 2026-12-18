# PythonAnywhere: Web бетіндегі "WSGI configuration file" ішіне осы мәтінді толық көшіріңіз.
# USERNAME орнына өз PythonAnywhere атыңызды жазыңыз.
import os
import sys

PROJECT = "/home/USERNAME/ubt-server"
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

# Бетті GitHub Pages-тен ашқанда API шақыруға рұқсат (үтірмен бірнеше сайт жазуға болады)
os.environ.setdefault("UBT_ORIGINS", "https://diarmadiev09-netizen.github.io")
# PythonAnywhere прокси арқылы жұмыс істейді: оқушының нақты IP-і X-Real-IP тақырыбында
os.environ.setdefault("UBT_TRUST_PROXY", "1")
# Желілік дискіде SQLite WAL журналы сенімсіз
os.environ.setdefault("UBT_SQLITE_WAL", "0")

from server import create_app  # noqa: E402

application = create_app()
