"""DNS Mapper analysis and visualisation modules."""
import warnings

# dnspython registers the obsolete DSA algorithm on import; the notice is not actionable here.
warnings.filterwarnings("ignore", message="DSA is deprecated")
