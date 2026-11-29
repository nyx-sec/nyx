from yaml import dump, load, Loader


def clone_settings(settings):
    """Deep-copy a settings object this process built by round-tripping it
    through YAML; no outside data is read."""
    text = dump(settings)
    return load(text, Loader=Loader)


def default_settings():
    # The only caller passes a literal the process built itself.
    return clone_settings({"debug": False})
