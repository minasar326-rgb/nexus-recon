"""Built-in modules (the 15 required by the platform spec)."""
from .docker import DockerAudit
from .files import HashAnalysis, LogAnalysis, MalwareStatic, PasswordPolicy
from .linux import LinuxAudit
from .network import NetworkDiscovery, PortScan, ServiceEnum
from .web import DnsAnalysis, HttpHeaders, SubdomainEnum, TlsAnalysis, VulnAssessment, WebAssessment

ALL = [NetworkDiscovery, PortScan, ServiceEnum, DnsAnalysis, SubdomainEnum, WebAssessment, TlsAnalysis, HttpHeaders, VulnAssessment,
       LinuxAudit, DockerAudit, MalwareStatic, HashAnalysis, PasswordPolicy, LogAnalysis]
