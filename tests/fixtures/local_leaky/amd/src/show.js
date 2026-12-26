import Ajax from 'core/ajax';
import Modal from 'core/modal';
import {add as addToast} from 'core/toast';
import {getString} from 'core/str';
import Templates from 'core/templates';

const escapeHtml = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const load = (q) => Ajax.call([{methodname: 'local_leaky_get', args: {q}}])[0];

const row = (note) => `<li data-id="${note.id}">${escapeHtml(note.title)} ${note.name}</li>`;
const badRow = (note) => `<li>${note.title}</li>`;

export const init = async({label, count}) => {
    const root = document.querySelector('[data-region="leaky"]');
    root.innerHTML = label; // BAD xss-html
    root.innerHTML = count;
    root.innerHTML = escapeHtml(label);
    root.textContent = label;
    const button = root.querySelector('button');
    Modal.create({title: button.dataset.title, body: ''}); // BAD xss-html
    Modal.create({title: button.dataset.formatted, body: ''}); // BAD xss-entity
    Modal.create({title: escapeHtml(button.dataset.title), body: ''});
    addToast(await getString('saved', 'local_leaky', button.getAttribute('data-q'))); // BAD xss-html
    addToast(await getString('saved', 'local_leaky'));
    const result = await load('x');
    root.innerHTML = result.notes.map(row).join('');
    root.innerHTML = '<ul>' + result.notes.map((note) => badRow(note)).join('') + '</ul>'; // BAD xss-html
    root.innerHTML = result.text;
    root.innerHTML = `<b title="${result.text}">x</b>`; // BAD xss-html
    load('y').then(({notes}) => {
        for (const {title, name} of notes) {
            root.insertAdjacentHTML('beforeend', title); // BAD xss-html
            root.insertAdjacentHTML('beforeend', name);
        }
        return notes;
    });
    const {html} = await Templates.renderForPromise('local_leaky/fromscript', {name: button.dataset.title});
    root.innerHTML = html;
};
