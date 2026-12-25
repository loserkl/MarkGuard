import '@fontsource-variable/inter'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App'
import { FloatingBallApp } from './components/FloatingBallApp'
import './styles/index.css'

const isFloatBall = new URLSearchParams(window.location.search).get('window') === 'float-ball'
if (isFloatBall) {
  document.documentElement.classList.add('mg-float-window')
}

const rootEl = document.getElementById('root')
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>{isFloatBall ? <FloatingBallApp /> : <App />}</StrictMode>
  )
}
