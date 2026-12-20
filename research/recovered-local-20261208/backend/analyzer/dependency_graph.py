import time
import networkx as nx


MAX_SKILLS = 256
MAX_NODES = 512
MAX_EDGES = 4096


class DependencyGraphError(ValueError):
    pass


def validate_name(name):
    if not isinstance(name, str):
        raise DependencyGraphError("Invalid skill name")

    if not name.strip() or len(name) > 128:
        raise DependencyGraphError("Invalid skill name")


def build_dependency_graph(skills):
    if not isinstance(skills, dict):
        raise DependencyGraphError("Expected skill mapping")

    if len(skills) > MAX_SKILLS:
        raise DependencyGraphError("Skill limit exceeded")

    graph = nx.DiGraph()

    for name in skills:
        validate_name(name)
        graph.add_node(name, available=True)

    for name, dependencies in skills.items():
        if not isinstance(dependencies, (list, tuple)):
            raise DependencyGraphError("Invalid dependencies")

        if len(dependencies) > MAX_EDGES:
            raise DependencyGraphError("Dependency limit exceeded")

        for dependency in dependencies:
            validate_name(dependency)

            if dependency not in graph:
                graph.add_node(dependency, available=False)

            graph.add_edge(name, dependency)

            if graph.number_of_nodes() > MAX_NODES:
                raise DependencyGraphError("Node limit exceeded")

            if graph.number_of_edges() > MAX_EDGES:
                raise DependencyGraphError("Edge limit exceeded")

    return graph


def analyze_dependency_graph(skills):
    started = time.perf_counter()

    graph = build_dependency_graph(skills)

    missing = sorted(
        name for name, data in graph.nodes(data=True)
        if not data["available"]
    )

    cycles = []

    for component in nx.strongly_connected_components(graph):
        members = sorted(component)

        if len(members) > 1:
            cycles.append(members)

        elif graph.has_edge(members[0], members[0]):
            cycles.append(members)

    cycles.sort()

    transitive = {
        name: sorted(nx.descendants(graph, name))
        for name in sorted(skills)
    }

    requires_review = bool(missing or cycles)

    return {
        "total_nodes": graph.number_of_nodes(),
        "total_edges": graph.number_of_edges(),
        "missing_dependencies": missing,
        "circular_dependencies": cycles,
        "transitive_dependencies": transitive,
        "requires_review": requires_review,
        "resolution_time_ms": round(
            (time.perf_counter() - started) * 1000, 3
        ),
        "execution_enabled": False
    }
