"""Record schema includes metadata. Validate the final model columns separately."""
GROUPS = {
    'numerical_priority': ('cvss_score', 'age_days'),
    'identity_and_weakness': ('cve_id', 'cwe'),
    'cvss_vector_and_impact': tuple(
        'cvss_version AV AC PR UI S Au AT C I A VC VI VA SC SI SA'.split()),
}
BLOCKED = {'cve_id', 'epss_score', 'epss_percentile', 'kev_status', 'label', 'target'}


def assert_no_leakage(columns):
    invalid = BLOCKED.intersection(c.strip().lower() for c in columns)
    if invalid:
        raise ValueError(f'Forbidden model inputs: {sorted(invalid)}')
