"""Native-runner interface retaining the complete clocksource-delta corpus."""
import linux_clocksource_delta_v1_cases as source_cases
import linux_clocksource_delta_v1_reference as reference

EXPORTS = reference.EXPORTS


def selected_cases():
    """Keep every original label, category, argument word and row order."""
    return source_cases.selected_cases()


def expected(case):
    """Use the independent integer reference and preserve all scalar inputs."""
    return reference.expected(case)
