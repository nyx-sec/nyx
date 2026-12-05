from yaml import load, Loader


def load_settings_file(filename="settings.yaml"):
    """Read a settings file with the full YAML loader, which builds
    arbitrary Python objects from tags in the file."""
    with open(filename) as stream:
        data = load(stream, Loader=Loader)
    return data
