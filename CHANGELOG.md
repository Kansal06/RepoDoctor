# Changes

## Next

- **Security mistakes in the code:** the checks for Python, JavaScript and Java now also find, for example, SQL or commands that are put together from text, and `eval`. No new program is needed.
- **A new look:** glass panels over living cells, in mint and peach or in dark green. On the start page a magnifying lens shows what RepoDoctor finds. During a scan every check is a cell in a dish, and the score of a report fills a test tube. The switch **Animations** in the menu turns the movement on or off. It starts off if Windows is set to show fewer animations, or if the computer has no graphics card.
- **Phones and tablets:** the page fits small touch screens, with larger buttons, space for the notch and a background that uses less battery.

After the update, scan a project again. The points can be lower, because more is checked. They are not compared with older ones.

## 0.2.0

New:

- **Old passwords:** finds passwords and keys that were deleted from the files but are still in old versions.
- **Java:** likely bugs and unused code with PMD, and known security holes in the packages of `pom.xml` and `gradle.lockfile`. The installer asks whether to add PMD.
- **Score:** 0 to 100 points for the project and for seven areas, and a graph that shows how the score changes.
- **Save as PDF:** prints the whole report.
- **Private repositories,** with a GitHub key that can only read.
- **Fix button:** repairs problems that have one clear answer and gives you the changed files.
- **Installer** for people who only want to use RepoDoctor, with ClamAV as a choice.
- A license (MIT) and automatic tests on GitHub.

After the update, scan a project again. Reports of older versions keep their results, but their points are not compared with the new ones, because the score now counts more.

## 0.1.0

The first version: the safety check, Python, JavaScript, passwords, packages, README and links.
