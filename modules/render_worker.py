"""Standalone process: DOT on stdin, rendered diagram on stdout (bundled Graphviz engine)."""
import sys


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"svg", "png", "pdf"}:
        return 2
    import pygraphviz
    source = sys.stdin.buffer.read().decode("utf-8")
    sys.stdout.buffer.write(pygraphviz.AGraph(string=source).draw(format=sys.argv[1], prog="dot"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
