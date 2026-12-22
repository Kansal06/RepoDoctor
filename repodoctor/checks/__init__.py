from .eslint import EslintCheck
from .gitleaks import GitleaksCheck
from .links import LinksCheck
from .osv import OsvCheck
from .readme import ReadmeCheck
from .ruff import RuffCheck

ALL = (RuffCheck, EslintCheck, GitleaksCheck, OsvCheck, ReadmeCheck, LinksCheck)  # order on the page
