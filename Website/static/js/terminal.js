/* Replays of the recorded terminal examples. The picture stays until someone presses play; only then are ConsoleMonster's
   player and the recording loaded. Without JavaScript the picture and its text version are all there is. */

(function () {
    'use strict';

    function load(tag, attributes) {
        return new Promise(function (resolve, reject) {
            var element = document.createElement(tag);
            Object.keys(attributes).forEach(function (name) { element[name] = attributes[name]; });
            element.onload = resolve;
            element.onerror = reject;
            document.head.appendChild(element);
        });
    }

    var player = null;

    function loadPlayer() {
        player = player || Promise.all([
            load('link', { rel: 'stylesheet', href: '/terminal/player.css' }),
            load('script', { src: '/terminal/player.js' })
        ]);
        return player;
    }

    document.querySelectorAll('[data-dd-replay]').forEach(function (screen) {
        var button = screen.querySelector('.dd-term__play');
        button.hidden = false;
        button.addEventListener('click', function () {
            // The narrow recording was made in a small terminal, so it reads well where the wide one would have to scroll.
            var source = screen.getAttribute(screen.clientWidth < 1000 ? 'data-dd-replay-narrow' : 'data-dd-replay');
            button.disabled = true;
            Promise.all([loadPlayer(), fetch(source).then(function (response) {
                if (!response.ok) { throw new Error(String(response.status)); }
                return response.json();
            })]).then(function (loaded) {
                var host = document.createElement('div');
                var frame = document.createElement('div');
                frame.className = 'dd-term__player';
                frame.appendChild(host);
                screen.replaceChildren(frame);
                window.ConsoleMonsterPlayer.mount(host, loaded[1]).play();
                host.focus({ preventScroll: true });
            }).catch(function () {
                player = null;
                button.disabled = false;
                button.textContent = 'Could not load it. Try again';
            });
        });
    });
}());
