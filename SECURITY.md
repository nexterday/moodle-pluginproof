# Security

## Faults in PluginProof

Please report them privately with "Report a vulnerability" in the tab "Security" of the repository. I do this in my spare
time and answer as soon as I can. Only the latest release gets fixes.

Of special interest: a plugin that leaves the container of `prove` or `guards`, code of a plugin that runs during `scan`
(it must only be read), and a report that a plugin can change or hide.

## Faults in a plugin that PluginProof found

Check the finding by hand first, some are wrong. If it is real, tell the maintainer of the plugin privately, and give them
time before you write about it.
