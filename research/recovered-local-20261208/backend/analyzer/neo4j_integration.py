from uuid import uuid4
from neo4j import GraphDatabase

from .dependency_graph import (
    build_dependency_graph,
    analyze_dependency_graph
)


class Neo4jGraphStore:

    def __init__(self, password):
        self.driver = GraphDatabase.driver(
            "bolt://127.0.0.1:7687",
            auth=("neo4j", password),
            connection_timeout=10
        )

    def verify_connection(self):
        self.driver.verify_connectivity()
        return True

    def save_graph(self, skills):
        graph = build_dependency_graph(skills)
        report = analyze_dependency_graph(skills)

        graph_id = str(uuid4())

        nodes = [
            {
                "name": name,
                "available": data["available"]
            }
            for name, data in graph.nodes(data=True)
        ]

        edges = [
            {"source": source, "target": target}
            for source, target in graph.edges()
        ]

        reachable = [
            {"source": source, "target": target}
            for source, targets in
            report["transitive_dependencies"].items()
            for target in targets
        ]

        def write_graph(tx):
            tx.run(
                """
                CREATE (:AgentGuardGraph {id: $id})
                """,
                id=graph_id
            ).consume()

            tx.run(
                """
                MATCH (g:AgentGuardGraph {id: $id})
                UNWIND $nodes AS node
                CREATE (s:AgentGuardSkill {
                    name: node.name,
                    available: node.available
                })
                CREATE (g)-[:CONTAINS]->(s)
                """,
                id=graph_id,
                nodes=nodes
            ).consume()

            tx.run(
                """
                MATCH (g:AgentGuardGraph {id: $id})
                UNWIND $edges AS edge
                MATCH (g)-[:CONTAINS]->(a:AgentGuardSkill {
                    name: edge.source
                })
                MATCH (g)-[:CONTAINS]->(b:AgentGuardSkill {
                    name: edge.target
                })
                CREATE (a)-[:DEPENDS_ON]->(b)
                """,
                id=graph_id,
                edges=edges
            ).consume()

            tx.run(
                """
                MATCH (g:AgentGuardGraph {id: $id})
                UNWIND $edges AS edge
                MATCH (g)-[:CONTAINS]->(a:AgentGuardSkill {
                    name: edge.source
                })
                MATCH (g)-[:CONTAINS]->(b:AgentGuardSkill {
                    name: edge.target
                })
                CREATE (a)-[:REACHES]->(b)
                """,
                id=graph_id,
                edges=reachable
            ).consume()

        with self.driver.session(database="neo4j") as session:
            session.execute_write(write_graph)

        return {
            "graph_id": graph_id,
            "nodes_saved": len(nodes),
            "relationships_saved": len(edges),
            "status": "SAVED",
            "execution_enabled": False
        }

    def get_dependencies(self, graph_id, skill_name):
        with self.driver.session(database="neo4j") as session:
            result = session.run(
                """
                MATCH (g:AgentGuardGraph {id: $id})
                    -[:CONTAINS]->(s:AgentGuardSkill {
                        name: $name
                    })
                OPTIONAL MATCH
                    (s)-[:REACHES]->(d:AgentGuardSkill)
                RETURN s.name AS skill,
                       collect(d.name) AS dependencies
                """,
                id=graph_id,
                name=skill_name
            )

            record = result.single()

            if record is None:
                raise ValueError("Skill or graph not found")

            return sorted(record["dependencies"])

    def close(self):
        self.driver.close()
