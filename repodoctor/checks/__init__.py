from .eslint import EslintCheck
from .gitleaks import GitleaksCheck
from .history import HistoryCheck
from .links import LinksCheck
from .osv import OsvCheck
from .pmd import PmdCheck
from .readme import ReadmeCheck
from .ruff import RuffCheck

ALL = (RuffCheck, EslintCheck, PmdCheck, GitleaksCheck, HistoryCheck, OsvCheck, ReadmeCheck, LinksCheck)  # order on the page
