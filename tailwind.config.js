// Tailwind builds public/tailwind.css from the classes used in the pages.
// After changing any HTML (or avatar-helper.js), run:  npm run build:css
module.exports = {
  content: ['./public/*.html', './public/avatar-helper.js'],
  theme: { extend: {} },
  plugins: []
};
