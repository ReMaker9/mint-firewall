<img src="packaging/mint-firewall.svg" alt="" width="96" height="96">

# Mint Firewall

GTK 4 und Python 3 für Linux Mint Cinnamon. Die Anwendung verwaltet Portregeln und Prozessregeln, protokolliert die Portnutzung seit dem Öffnen und kann neue Programminstanzen mit privatem Netzwerk starten.

## Starten

Das [DEB-Paket für Linux Mint herunterladen](https://github.com/ReMaker9/mint-firewall/releases/latest), per Doppelklick installieren und im Startmenü **Mint Firewall** wählen. Die Anwendung wurde unter Linux Mint 27 Cinnamon getestet.

Zum direkten Start aus dem Projektordner genügt `./mint-firewall`. Mit `./mint-firewall --portnutzung` öffnet sich beim Start direkt die Portansicht. Die Oberfläche als normaler Benutzer starten. Für eine dauerhafte Installation empfiehlt sich das Paket mit systemweit geschützten Programmdateien. Nur vertrauenswürdige Programmdateien entsperren.

**Verwaltung entsperren** startet über PolicyKit einen eigenen Python-Hilfsprozess mit Administratorrechten. Die Freigabe endet beim Sperren oder Schließen. Die Oberfläche, die Programmauswahl und isolierte Programme laufen im Benutzerkonto. Der Programmstart verändert keine Regeln.

## Regeln

1. **Alle Regeln**, **Prozesse** oder **Ports** wählen und die Verwaltung entsperren.
2. **Regel hinzufügen** wählen. Unter **Port** eine Nummer von 1 bis 65535 eingeben oder eine Vorlage wählen. Richtung, TCP, UDP oder beide und die Aktion festlegen. Unter **Prozess** nach Name oder PID suchen und die angezeigte cgroup prüfen.
3. **Überall** lässt das Adressfeld leer. **Heimnetz** trägt ein erkanntes lokales IPv4-Netz ein. Bei mehreren Netzen die Auswahl prüfen. **Einzelgerät** erlaubt die Eingabe einer IP-Adresse. IPv4, IPv6 und CIDR-Netze sind möglich.
4. Zusammenfassung prüfen und bestätigen. Die Schalter rechts nehmen Regeln aus der Firewall heraus oder setzen sie wieder ein. Zum Bearbeiten oder Löschen eine Zeile auswählen. Über **Portnutzung** wird der Verlauf passend zum Prozess oder Port gefiltert.

[UFW](https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html) speichert die Portregeln. Neue und wieder aktivierte Regeln stehen am Anfang der UFW-Benutzerregeln. Eingehend zählt der lokale Zielport, ausgehend der Zielport der Gegenstelle. Bestehende Verbindungen können wegen der Zustandsverfolgung weiterlaufen. UFW verarbeitet eigene Vorregeln zuerst. Ist UFW aus, sind die Portregeln gespeichert und erst nach **UFW aktivieren** wirksam. Vor der Aktivierung insbesondere Fernzugriff und SSH prüfen.

Das Panel kennzeichnet seine Regeln mit einer eigenen ID und speichert die Zuordnung sowie deaktivierte Regeln unter `/var/lib/mint-firewall/rules.json`. Fremde UFW-Einträge stehen separat unter **Weitere UFW-Regeln** zur Ansicht. Die Anwendung ersetzt keine fremden Einträge und leert keine Firewall-Ketten. Die Schalter zeigen den gespeicherten Zustand. Warnsymbole melden fehlende Regeln, inaktive UFW und beendete Gruppen. Die Anwendung prüft den Zustand regelmäßig. Eine Deinstallation lässt gespeicherte Regeln bestehen. Wer sie entfernen möchte, löscht sie vorher im Panel.

### Prozessregeln

[iptables und ip6tables mit cgroup v2](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html) prüfen ausgehende Pakete vor den UFW-Regeln. Die zuletzt eingefügte passende Prozessregel hat Vorrang. Die Auswahl der PID bestimmt die Gruppe. Betroffen sind die Sockets aller Prozesse der cgroup und ihrer Untergruppen, auch bei mehreren Programmen in derselben Gruppe. Bei geteilten Gruppen zuerst den angezeigten Pfad prüfen. Der Netzwerk-Namensraum muss zur Firewall passen.

Die Regeln gelten für die Lebensdauer dieser Gruppe und werden nach einem Neustart nicht auf eine möglicherweise andere Instanz übertragen. Abgelaufene Regeln lassen sich löschen oder durch Bearbeiten einem neu gewählten Prozess zuordnen. Systemweite Sammelgruppen sind von der Auswahl ausgeschlossen. Regeländerungen über IPv4 und IPv6 erfolgen nacheinander. Bei Fehlern versucht das Programm, die vorherigen Regeln wiederherzustellen. Die Reihenfolge kann sich dabei ändern.

## Portnutzung

Die Erfassung startet mit dem Fenster und fragt ungefähr einmal pro Sekunde die TCP- und UDP-Sockets über `ss` ab. **Seit Start** zeigt die Sitzung, **Aktuell** umfasst aktive, gebundene und lauschende Ports, **Beendet** zeigt früher beobachtete Einträge. Im Feld **Anwendung suchen** genügt ein Teil des Prozessnamens. Die Suche ignoriert Groß- und Kleinschreibung und lässt sich mit PID und Port kombinieren. **Esc** im Suchfeld löscht nur den Suchtext. Der lokale Port ist getrennt vom Port der Gegenstelle auswählbar. Die Zeitleiste zeigt die beobachtete Dauer. Details erscheinen mit einem Klick auf die Zeile.

Die Liste liegt nur im Arbeitsspeicher. Sehr kurze Verbindungen können zwischen Abfragen liegen. Die Zeiten sind Beobachtungszeiten. Die TCP-Richtung wird anhand lauschender Ports geschätzt. Bei UDP kann die Richtung offen bleiben. Für fremde oder bereits geschlossene Sockets fehlen teils PID und Name. Nach dem Entsperren kann das Panel mehr laufenden Sockets Prozesse zuordnen. Die Messung bezieht sich auf den Netzwerk-Namensraum des Panels.

## Isolation

Unter **Isolation** ein installiertes Programm suchen oder über **Datei auswählen** eine ausführbare Datei wählen. **Isoliert starten** erstellt einen transienten systemd-Benutzerdienst mit eigenem Laufzeitverzeichnis, eigener D-Bus-Sitzung und [PrivateNetwork](https://man7.org/linux/man-pages/man5/systemd.exec.5.html). Der Starter prüft vor der Ausführung, ob ein eigener Netzwerk-Namensraum mit ausschließlich Loopback vorliegt. Bei einem Fehler bricht er ab. Neue Instanz und Kindprozesse haben keinen direkten Zugang zum Internet oder Heimnetz. **Instanz beenden** stoppt die gesamte Dienstgruppe. Änderungen vorher speichern. Das Schließen des Panels lässt laufende Programme bestehen. Nach erneutem Öffnen zeigt das Panel aktive Einheiten wieder an.

Die Netzwerkisolation schränkt lokale Dateien und erreichbare lokale Dienste nicht generell ein. Sie ist keine vollständige Sandbox für Schadsoftware. Bereits laufende Instanzen behalten ihren Netzwerkzugriff. Programme mit eigener Instanzweiterleitung vorher schließen. Manche Flatpaks, AppImages und Programme mit speziellen Startbedingungen sind mit einem privaten Netzwerk oder einer eigenen D-Bus-Sitzung inkompatibel. Für direkt gestartete Firefox-, Thunderbird- und gängige Chromium-Programme verwendet der Starter ein temporäres Profil, das mit dem Dienst entfernt wird. Wichtige Daten außerhalb des Profils speichern.

## Entwicklung

Für die Zielumgebung Linux Mint 27 sind die Paketabhängigkeiten in `build-deb` festgelegt. Erforderlich sind u. a. GTK 4, PyGObject, pycairo, psutil, UFW, iptables, iproute2, PolicyKit, D-Bus und systemd ab Version 255 mit Benutzerinstanz, cgroup v2 und unterstützten Benutzer- und Netzwerk-Namensräumen.

```sh
/usr/bin/python3 -m unittest -v
./build-deb
./mint-firewall
```

Der ursprüngliche Entwurf liegt zusammen mit seinen Bildvorschauen in `Firewall.figcraft` und den PNG-Dateien im Quellordner. Die Anwendung liest daraus keine Daten. Die im Entwurf eingebetteten Programmsymbole stammen aus [Mint-Y](https://github.com/linuxmint/mint-y-icons/blob/master/debian/copyright), © 2015 Sam Hewitt und Alexey Varfolomeev, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Die Anwendung nutzt das installierte Symbolthema.
