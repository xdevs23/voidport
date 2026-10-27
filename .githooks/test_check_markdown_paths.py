import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

loader = SourceFileLoader(
    "check_markdown_paths", str(Path(__file__).with_name("check-markdown-paths"))
)
check = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(check)

TRACKED = check.tracked_paths(["examples/state.toml", "kernel/ladder", "check"])


class RepositoryPathsIn(unittest.TestCase):
    def test_a_tracked_file_or_folder_is_named(self):
        self.assertEqual(
            check.repository_paths_in("Run `kernel/ladder`. See examples/.", TRACKED),
            ["kernel/ladder", "examples/."],
        )

    def test_a_path_from_the_current_folder_is_named(self):
        self.assertEqual(check.repository_paths_in("$ ./check", TRACKED), ["./check"])

    def test_paths_outside_the_repository_are_not_named(self):
        line = (
            "Copy lib/udev/rules.d/60-voidport.rules to /etc/udev/rules.d and "
            "mount voidport://10.0.2.2:9000/@project/examples on /mnt/examples."
        )
        self.assertEqual(check.repository_paths_in(line, TRACKED), [])


if __name__ == "__main__":
    unittest.main()
